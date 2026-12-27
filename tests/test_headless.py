#!/usr/bin/env python3
"""pyetrade headless authorization unit tests"""

import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler
from http.server import HTTPServer
from unittest.mock import MagicMock
from unittest.mock import patch
from urllib.parse import parse_qs
from urllib.parse import urlencode
from urllib.parse import urlparse

from pyetrade import headless
from pyetrade.authorization import ETradeAuthorizationError


# --------------------------------------------------------------------------- #
# Fake Playwright objects: simulate the E*TRADE pages as a small state machine
# --------------------------------------------------------------------------- #
class FakeTimeout(Exception):
    pass


class FakeLocator:
    def __init__(self, page, selector):
        self.page = page
        self.selector = selector

    @property
    def first(self):
        return self

    def count(self):
        return 1 if self.selector in self.page.visible else 0

    def is_visible(self):
        return self.selector in self.page.visible

    def fill(self, value):
        self.page.filled[self.selector] = value

    def press(self, key):
        self.page.pressed.append((self.selector, key))
        self.page.on_click(self.selector)

    def click(self):
        self.page.clicked.append(self.selector)
        self.page.on_click(self.selector)

    def input_value(self):
        return self.page.values.get(self.selector, "")

    def inner_text(self):
        return self.page.values.get(self.selector, "")


class FakePage:
    """Drives a scripted sequence of page states."""

    LOGIN = {"#USER", "#password", "#mfaLogonButton"}
    OTP = {
        "#sendOTPCodeBtn",
        "#verificationCode",
        "fieldset > div:nth-child(1) > label",
        "button:has-text('Continue')",
    }
    ACCEPT = {"input[name='submit'][value='Accept']"}
    CODE = {"div[style*='text-align:center'] > input[type='text']"}

    def __init__(
        self,
        mfa=False,
        callback_url=None,
        good_password="pw",
        good_otp=None,
        verifier="VERIF1",
    ):
        self.mfa = mfa
        self.callback_url = callback_url
        self.good_password = good_password
        self.good_otp = good_otp
        self.verifier_code = verifier
        self.url = "about:blank"
        self.visible = set()
        self.values = {}
        self.filled = {}
        self.clicked = []
        self.pressed = []
        self.routes = []
        self.listeners = []
        self.redirect_via = "event"
        self.screenshots = []
        self.waited = 0
        self.closed = False

    # Playwright API subset
    def goto(self, url, **kwargs):
        self.url = url
        self.visible = set(self.LOGIN)

    def locator(self, selector):
        return FakeLocator(self, selector)

    def route(self, matcher, handler):
        self.routes.append((matcher, handler))

    def on(self, event, handler):
        self.listeners.append((event, handler))

    def wait_for_load_state(self, *args, **kwargs):
        pass

    def wait_for_timeout(self, ms):
        self.waited += ms

    def screenshot(self, **kwargs):
        self.screenshots.append(kwargs)

    # State transitions
    def on_click(self, selector):
        if selector == "#mfaLogonButton":
            if self.filled.get("#password") != self.good_password:
                self.visible = set(self.LOGIN) | {".error"}
                self.values[".error"] = "  Invalid   user ID or password. "
            elif self.mfa:
                self.visible = set(self.OTP)
            else:
                self.visible = set(self.ACCEPT)
        elif selector == "button:has-text('Continue')":
            if self.filled.get("#verificationCode") == self.good_otp:
                self.visible = set(self.ACCEPT)
            else:
                self.visible = set(self.OTP)
        elif selector == "input[name='submit'][value='Accept']":
            if self.callback_url:
                self._redirect(
                    self.callback_url
                    + "?oauth_token=abc&oauth_verifier="
                    + self.verifier_code
                )
            else:
                self.visible = set(self.CODE)
                self.values["div[style*='text-align:center'] > input[type='text']"] = (
                    self.verifier_code
                )

    def _redirect(self, url):
        self.visible = set()
        request = MagicMock()
        request.url = url
        if self.redirect_via == "event":
            # Real browsers: a 302 is followed without consulting routes; the
            # navigation may then fail if the callback host does not exist.
            for event, handler in self.listeners:
                if event == "request":
                    handler(request)
            self.url = "chrome-error://chromewebdata/"
            return
        for matcher, handler in self.routes:
            if matcher(url):
                route = MagicMock()
                route.request = request
                handler(route)
                self.fulfilled = route.fulfill.call_args
                self.url = url
                return
        self.url = url


class FakeContext:
    def __init__(self, page):
        self.pages = []
        self._page = page
        self.timeout = None
        self.closed = False

    def new_page(self):
        self.pages.append(self._page)
        return self._page

    def set_default_timeout(self, ms):
        self.timeout = ms

    def close(self):
        self.closed = True


class FakeBrowser:
    def __init__(self, page):
        self.context = FakeContext(page)
        self.closed = False

    def new_context(self, **kwargs):
        self.context.kwargs = kwargs
        return self.context

    def close(self):
        self.closed = True


class FakeBrowserType:
    def __init__(self, page):
        self.page = page
        self.launch_kwargs = None
        self.persistent = None

    def launch(self, **kwargs):
        self.launch_kwargs = kwargs
        self.browser = FakeBrowser(self.page)
        return self.browser

    def launch_persistent_context(self, user_data_dir, **kwargs):
        self.persistent = (user_data_dir, kwargs)
        context = FakeContext(self.page)
        context.pages.append(self.page)  # persistent contexts open a page
        self.context = context
        return context


class FakePlaywright:
    def __init__(self, page):
        self.chromium = FakeBrowserType(page)
        self.firefox = FakeBrowserType(page)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeSyncApi:
    TimeoutError = FakeTimeout
    Error = Exception

    def __init__(self, page):
        self.playwright = FakePlaywright(page)

    def sync_playwright(self):
        return self.playwright


def make_oauth(page, **kwargs):
    kwargs.setdefault("timeout", 5)
    kwargs.setdefault("poll_interval", 0)
    oauth = headless.ETradeHeadlessOAuth("key", "secret", "user", "pw", **kwargs)
    oauth._import_playwright = lambda: FakeSyncApi(page)
    return oauth


class TestETradeHeadlessOAuth(unittest.TestCase):
    """Flow logic with a fake browser"""

    def test_oob_flow(self):
        page = FakePage()
        oauth = make_oauth(page)
        self.assertEqual(
            oauth.get_verifier(
                "https://us.etrade.com/e/t/etws/authorize?key=k&token=t"
            ),
            "VERIF1",
        )
        self.assertEqual(page.filled["#USER"], "user")
        self.assertEqual(page.filled["#password"], "pw")
        self.assertEqual(
            page.clicked, ["#mfaLogonButton", "input[name='submit'][value='Accept']"]
        )
        self.assertEqual(page.routes, [])
        self.assertEqual(oauth.verifier, "VERIF1")
        # browser lifecycle
        chromium = oauth._import_playwright().playwright.chromium
        self.assertIsNone(chromium.persistent)

    def test_removed_callback_uses_displayed_verifier(self):
        page = FakePage()
        oauth = make_oauth(
            page, callback_url="https://myapp.invalid/etrade", timeout=0.2
        )
        self.assertEqual(
            oauth.get_verifier("https://us.etrade.com/authorize"), "VERIF1"
        )

    def test_manual_sign_in_waits_for_user_before_approval(self):
        page = FakePage(verifier="5AB2C")
        oauth = headless.ETradeHeadlessOAuth("key", "secret", headless=False)
        oauth._import_playwright = lambda: FakeSyncApi(page)
        states = iter([page.OTP, page.ACCEPT])

        def user_sign_in(ms):
            page.visible = next(states, page.visible)

        page.wait_for_timeout = user_sign_in
        self.assertEqual(oauth.get_verifier("https://us.etrade.com/authorize"), "5AB2C")
        self.assertEqual(page.filled, {})
        self.assertEqual(page.clicked, ["input[name='submit'][value='Accept']"])

    def test_headless_requires_credentials(self):
        with self.assertRaisesRegex(ValueError, "username and password"):
            headless.ETradeHeadlessOAuth("key", "secret")

    def test_incomplete_credentials(self):
        with self.assertRaisesRegex(ValueError, "username and password"):
            headless.ETradeHeadlessOAuth(
                "key", "secret", username="user", headless=False
            )

    def test_security_code_absent_from_login_form(self):
        page = FakePage()
        source = MagicMock()
        oauth = make_oauth(page, security_code=source)
        with self.assertRaisesRegex(ETradeAuthorizationError, "security code"):
            oauth.get_verifier("https://us.etrade.com/authorize")
        source.assert_not_called()
        self.assertEqual(page.clicked, [])

    def test_invalid_security_code_stops_before_login(self):
        page = FakePage()
        page.LOGIN = page.LOGIN | {"#securityCode"}
        oauth = make_oauth(page, security_code="12345")
        with self.assertRaisesRegex(ETradeAuthorizationError, "six-digit"):
            oauth.get_verifier("https://us.etrade.com/authorize")
        self.assertEqual(page.clicked, [])

    def test_untrusted_redirect_cannot_receive_login(self):
        page = FakePage()
        oauth = make_oauth(page)
        with self.assertRaisesRegex(ETradeAuthorizationError, "origin"):
            oauth.get_verifier("https://us.etrade.com.example.org/authorize")
        self.assertEqual(page.filled, {})

    def test_navigation_error_redacts_request_token(self):
        page = FakePage()
        url = "https://us.etrade.com/authorize?token=sensitive"
        page.goto = MagicMock(
            side_effect=FakeTimeout("net::ERR_HTTP2_PROTOCOL_ERROR at " + url)
        )
        with self.assertRaisesRegex(
            ETradeAuthorizationError, "ERR_HTTP2_PROTOCOL_ERROR"
        ) as error:
            make_oauth(page).get_verifier(url)
        self.assertNotIn("sensitive", str(error.exception))

    def test_callback_flow_intercepted_with_totp(self):
        page = FakePage(
            mfa=True, callback_url="https://myapp.invalid/etrade", good_otp="123456"
        )
        page.redirect_via = "route"
        pyotp = MagicMock()
        with patch.dict("sys.modules", {"pyotp": pyotp}):
            pyotp.TOTP.return_value.now.return_value = "123456"
            oauth = make_oauth(
                page,
                callback_url="https://myapp.invalid/etrade/",
                totp_secret=lambda: "JBSWY3DPEHPK3PXP",
                screenshot_on_error="/tmp/never.png",
            )
            self.assertEqual(
                oauth.get_verifier("https://us.etrade.com/authorize"), "VERIF1"
            )
        pyotp.TOTP.assert_called_with("JBSWY3DPEHPK3PXP")
        self.assertEqual(page.filled["#verificationCode"], "123456")
        self.assertIn(
            "fieldset > div:nth-child(1) > label", page.clicked
        )  # trust device
        self.assertNotIn("#sendOTPCodeBtn", page.clicked)  # TOTP needs no SMS
        self.assertEqual(page.fulfilled.kwargs["status"], 200)
        self.assertEqual(page.screenshots, [])

    def test_callback_flow_redirect_captured_from_request_event(self):
        page = FakePage(callback_url="http://localhost:8080/etrade")
        oauth = make_oauth(page, callback_url="http://localhost:8080/etrade")
        self.assertEqual(
            oauth.get_verifier("https://us.etrade.com/authorize"), "VERIF1"
        )
        self.assertEqual(page.url, "chrome-error://chromewebdata/")
        self.assertFalse(hasattr(page, "fulfilled"))

    def test_callback_flow_reads_page_url(self):
        page = FakePage(callback_url="http://localhost:8080/etrade")
        oauth = make_oauth(page, callback_url="http://localhost:8080/etrade")
        page.redirect_via = "route"
        page.route = MagicMock()  # Only the final browser URL is available.
        self.assertEqual(
            oauth.get_verifier("https://us.etrade.com/authorize"), "VERIF1"
        )
        self.assertTrue(page.url.startswith("http://localhost:8080/etrade?"))

    def test_callback_rejects_unrelated_verifier_url(self):
        page = FakePage(callback_url="https://unrelated.invalid/etrade")
        page.redirect_via = "route"
        oauth = make_oauth(page, callback_url="https://myapp.invalid/etrade")
        with self.assertRaisesRegex(ETradeAuthorizationError, "origin"):
            oauth.get_verifier("https://us.etrade.com/authorize")

    def test_callback_event_ignores_other_requests(self):
        page = FakePage(callback_url="https://myapp.invalid/etrade")
        oauth = make_oauth(page, callback_url="https://myapp.invalid/etrade")
        page.goto("x")
        captured = {}
        oauth._intercept_callback(page, captured)
        other = MagicMock()
        other.url = "https://us.etrade.com/static/app.js"
        page.listeners[0][1](other)
        self.assertEqual(captured, {})
        hit = MagicMock()
        hit.url = "https://myapp.invalid/etrade/?oauth_verifier=ZZ9"
        page.listeners[0][1](hit)
        page.listeners[0][1](hit)  # idempotent
        self.assertEqual(captured, {"verifier": "ZZ9"})

    def test_callback_route_without_verifier_returns_400(self):
        page = FakePage(callback_url="https://myapp.invalid/etrade", verifier="")
        page.redirect_via = "route"
        oauth = make_oauth(
            page, callback_url="https://myapp.invalid/etrade", timeout=0.2
        )
        with self.assertRaises(ETradeAuthorizationError):
            oauth.get_verifier("https://us.etrade.com/authorize")
        self.assertEqual(page.fulfilled.kwargs["status"], 400)

    def test_otp_callback_requests_code(self):
        page = FakePage(mfa=True, good_otp="654321")
        oauth = make_oauth(page, otp_callback=lambda: " 654321 ", trust_device=False)
        self.assertEqual(
            oauth.get_verifier("https://us.etrade.com/authorize"), "VERIF1"
        )
        self.assertIn("#sendOTPCodeBtn", page.clicked)
        self.assertEqual(page.clicked.count("#sendOTPCodeBtn"), 1)
        self.assertNotIn("fieldset > div:nth-child(1) > label", page.clicked)

    def test_otp_required_but_not_configured(self):
        page = FakePage(mfa=True)
        oauth = make_oauth(page, screenshot_on_error="/tmp/etrade-error.png")
        with self.assertRaisesRegex(ETradeAuthorizationError, "one-time code"):
            oauth.get_verifier("https://us.etrade.com/authorize")
        self.assertEqual(page.screenshots[0]["path"], "/tmp/etrade-error.png")

    def test_wrong_otp_times_out(self):
        page = FakePage(mfa=True, good_otp="000000")
        oauth = make_oauth(page, otp_callback=lambda: "111111", timeout=0.2)
        with self.assertRaisesRegex(ETradeAuthorizationError, "Timed out"):
            oauth.get_verifier("https://us.etrade.com/authorize")

    def test_login_rejected(self):
        page = FakePage(good_password="other")
        oauth = make_oauth(page)
        with self.assertRaisesRegex(
            ETradeAuthorizationError, "credentials: Invalid user ID or password."
        ):
            oauth.get_verifier("https://us.etrade.com/authorize")

    def test_login_without_password_field(self):
        page = FakePage()
        oauth = make_oauth(page, selectors={"password": "#nope"})
        with self.assertRaisesRegex(ETradeAuthorizationError, "no password field"):
            oauth.get_verifier("https://us.etrade.com/authorize")

    def test_login_presses_enter_without_button(self):
        page = FakePage()
        oauth = make_oauth(page, selectors={"logon": ["#missing"]})
        page.on_click_orig = page.on_click
        page.on_click = lambda sel: page.on_click_orig(
            "#mfaLogonButton" if sel == "#password" else sel
        )
        self.assertEqual(
            oauth.get_verifier("https://us.etrade.com/authorize"), "VERIF1"
        )
        self.assertEqual(page.pressed, [("#password", "Enter")])

    def test_verifier_value_validated(self):
        page = FakePage(verifier="not a code!")
        oauth = make_oauth(page, timeout=0.2)
        with self.assertRaisesRegex(ETradeAuthorizationError, "Timed out"):
            oauth.get_verifier("https://us.etrade.com/authorize")

    def test_locator_swallows_page_errors(self):
        page = FakePage()
        oauth = make_oauth(page)
        page.goto("x")
        broken = MagicMock()
        broken.locator.side_effect = RuntimeError("Execution context was destroyed")
        self.assertIsNone(oauth._locator(broken, "username"))
        self.assertEqual(oauth._error_suffix(page), "")

    def test_settle_ignores_timeout(self):
        page = FakePage()
        oauth = make_oauth(page)
        page.wait_for_load_state = MagicMock(side_effect=FakeTimeout("slow"))
        oauth._settle(page)
        self.assertTrue(page.wait_for_load_state.called)

    def test_authorize_end_to_end(self):
        page = FakePage()
        oauth = make_oauth(page)
        with patch("pyetrade.authorization.OAuth1Session") as MockSession:
            MockSession().fetch_request_token.return_value = {
                "oauth_token": "t",
                "oauth_callback_confirmed": "false",
            }
            MockSession().parse_authorization_response.return_value = {
                "oauth_token": "t"
            }
            MockSession().fetch_access_token.return_value = {
                "oauth_token": "a",
                "oauth_token_secret": "b",
            }
            self.assertEqual(
                oauth.authorize(), {"oauth_token": "a", "oauth_token_secret": "b"}
            )
            self.assertEqual(MockSession()._client.client.verifier, "VERIF1")
            self.assertEqual(
                page.url, "https://us.etrade.com/e/t/etws/authorize?key=key&token=t"
            )

    def test_module_authorize_helper(self):
        with patch.object(
            headless.ETradeHeadlessOAuth, "authorize", return_value={"ok": 1}
        ) as auth:
            self.assertEqual(
                headless.authorize("k", "s", "u", "p", timeout=3), {"ok": 1}
            )
            auth.assert_called_once_with()


class TestLaunchOptions(unittest.TestCase):
    def test_default_launch(self):
        page = FakePage()
        oauth = make_oauth(page)
        oauth.get_verifier("https://us.etrade.com/authorize")
        chromium = oauth._import_playwright().playwright.chromium
        # fresh fake per call; re-run launch directly to inspect
        api = FakeSyncApi(page)
        browser, context = oauth._launch(api.playwright)
        self.assertEqual(api.playwright.chromium.launch_kwargs["headless"], True)
        self.assertIn(
            "--disable-blink-features=AutomationControlled",
            api.playwright.chromium.launch_kwargs["args"],
        )
        self.assertNotIn("channel", api.playwright.chromium.launch_kwargs)
        self.assertEqual(context.kwargs["user_agent"], headless.DEFAULT_USER_AGENT)
        self.assertEqual(context.timeout, 5000)
        self.assertIsNotNone(browser)
        self.assertIsNone(chromium.persistent)

    def test_persistent_headed_firefox(self):
        page = FakePage()
        oauth = make_oauth(
            page,
            browser="firefox",
            headless=False,
            browser_channel=None,
            user_data_dir="/tmp/profile",
            slow_mo=10,
        )
        api = FakeSyncApi(page)
        browser, context = oauth._launch(api.playwright)
        self.assertIsNone(browser)
        user_data_dir, kwargs = api.playwright.firefox.persistent
        self.assertEqual(user_data_dir, "/tmp/profile")
        self.assertEqual(kwargs["headless"], False)
        self.assertEqual(kwargs["slow_mo"], 10)
        self.assertNotIn("args", kwargs)
        self.assertNotIn("user_agent", kwargs)  # headed: browser default UA
        self.assertEqual(context.pages, [page])

    def test_chrome_channel_and_custom_agent(self):
        page = FakePage()
        oauth = make_oauth(
            page, browser_channel="chrome", user_agent="UA/1.0", user_data_dir="/tmp/p"
        )
        api = FakeSyncApi(page)
        oauth._launch(api.playwright)
        _, kwargs = api.playwright.chromium.persistent
        self.assertEqual(kwargs["channel"], "chrome")
        self.assertEqual(kwargs["user_agent"], "UA/1.0")

    def test_get_verifier_uses_existing_page_and_closes(self):
        page = FakePage()
        oauth = make_oauth(page, user_data_dir="/tmp/p")
        api = FakeSyncApi(page)
        oauth._import_playwright = lambda: api
        self.assertEqual(
            oauth.get_verifier("https://us.etrade.com/authorize"), "VERIF1"
        )
        self.assertTrue(api.playwright.chromium.context.closed)


class TestFromEnv(unittest.TestCase):
    ENV = {
        "ETRADE_CONSUMER_KEY": "ck",
        "ETRADE_CONSUMER_SECRET": "cs",
        "ETRADE_USERNAME": "me",
        "ETRADE_PASSWORD": "pw",
    }

    def test_minimal(self):
        with patch.dict(os.environ, self.ENV, clear=True):
            oauth = headless.ETradeHeadlessOAuth.from_env(timeout=7)
        self.assertEqual((oauth.consumer_key, oauth.consumer_secret), ("ck", "cs"))
        self.assertEqual((oauth.username, oauth.password), ("me", "pw"))
        self.assertEqual(oauth.callback_url, "oob")
        self.assertIsNone(oauth.totp_secret)
        self.assertEqual(oauth.timeout, 7)

    def test_manual_sign_in(self):
        env = {"ETRADE_CONSUMER_KEY": "ck", "ETRADE_CONSUMER_SECRET": "cs"}
        with patch.dict(os.environ, env, clear=True):
            oauth = headless.ETradeHeadlessOAuth.from_env(headless=False)
        self.assertIsNone(oauth.username)
        self.assertIsNone(oauth.password)

    def test_optional_and_prefix(self):
        env = {"X_" + k.removeprefix("ETRADE_"): v for k, v in self.ENV.items()}
        env["X_CALLBACK_URL"] = "http://localhost:8080/etrade"
        env["X_TOTP_SECRET"] = "SECRET"
        with patch.dict(os.environ, env, clear=True):
            oauth = headless.ETradeHeadlessOAuth.from_env(prefix="X_")
        self.assertEqual(oauth.callback_url, "http://localhost:8080/etrade")
        self.assertEqual(oauth.totp_secret, "SECRET")

    def test_missing(self):
        with patch.dict(os.environ, {"ETRADE_CONSUMER_KEY": "ck"}, clear=True):
            with self.assertRaisesRegex(KeyError, "ETRADE_CONSUMER_SECRET"):
                headless.ETradeHeadlessOAuth.from_env()


class TestSelectors(unittest.TestCase):
    def test_override_string_and_list(self):
        oauth = headless.ETradeHeadlessOAuth(
            "k", "s", "u", "p", selectors={"username": "#u", "logon": ["#a", "#b"]}
        )
        self.assertEqual(oauth.selectors["username"], ["#u"])
        self.assertEqual(oauth.selectors["logon"], ["#a", "#b"])
        self.assertEqual(
            oauth.selectors["password"], headless.DEFAULT_SELECTORS["password"]
        )
        # defaults are copied, not shared
        oauth.selectors["password"].append("#x")
        self.assertNotIn("#x", headless.DEFAULT_SELECTORS["password"])


# --------------------------------------------------------------------------- #
# Integration test: real Playwright + Chromium against a local mock of E*TRADE
# --------------------------------------------------------------------------- #
def _playwright_available():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False
    try:
        with sync_playwright() as p:
            p.chromium.launch(headless=True).close()
        return True
    except Exception:
        return False


LOGIN_HTML = """<html><body>{error}
<form method="post" action="/login">
  <input id="USER" name="USER" type="text">
  <input id="password" name="PASSWORD" type="password">
  <input id="useSecurityCode" type="checkbox"
         onchange="document.getElementById('securityCode').hidden = !this.checked">
  <input id="securityCode" name="securityCode" type="text" hidden>
  <button id="mfaLogonButton" type="submit">Log On</button>
</form></body></html>"""
OTP_HTML = """<html><body>
<form method="post" action="/otp">
  <button id="sendOTPCodeBtn" type="button" onclick="this.textContent='Sent'">Send code</button>
  <input id="verificationCode" name="verificationCode" type="text">
  <fieldset><div><label><input type="radio" name="trust" value="yes"> Trust this device</label></div></fieldset>
  <button type="submit">Continue</button>
</form></body></html>"""
ACCEPT_HTML = """<html><body><p>Would you like to authorize pyetrade?</p>
<form method="post" action="/accept">
  <input id="acceptSubmit" type="submit" name="submit" value="Accept">
  <input type="submit" name="submit" value="Decline">
</form></body></html>"""
CODE_HTML = """<html><body><p>Your verification code is:</p>
<div><input type="text" value="{code}"></div></body></html>"""


class MockETradeHandler(BaseHTTPRequestHandler):
    server: "MockETrade"

    def _send(self, body, status=200, headers=None):
        payload = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(payload)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(payload)

    def _form(self):
        length = int(self.headers.get("Content-Length", 0))
        return {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}

    def do_GET(self):
        if urlparse(self.path).path == "/e/t/etws/authorize":
            self._send(LOGIN_HTML.format(error=""))
        else:
            self._send("<h1>nope</h1>", 404)

    def do_POST(self):
        if self.path == "/oauth/request_token":
            self._send(
                "oauth_token=request1&oauth_token_secret=secret1&oauth_callback_confirmed=true"
            )
            return
        if self.path == "/oauth/access_token":
            self.server.access_header = self.headers["Authorization"]
            self._send("oauth_token=access1&oauth_token_secret=secret2")
            return
        form = self._form()
        self.server.posts.append((self.path, form))
        if self.path == "/login":
            if form.get("USER") == "user" and form.get("PASSWORD") == "pw":
                self._send(OTP_HTML if self.server.mfa else ACCEPT_HTML)
            else:
                self._send(
                    LOGIN_HTML.format(error='<div class="error">Bad login</div>')
                )
        elif self.path == "/otp":
            self._send(
                ACCEPT_HTML
                if form.get("verificationCode") == self.server.otp
                else OTP_HTML
            )
        elif self.path == "/accept":
            if self.server.callback_url:
                query = urlencode(
                    {"oauth_token": "tok", "oauth_verifier": self.server.code}
                )
                self._send(
                    "", 302, {"Location": self.server.callback_url + "?" + query}
                )
            else:
                self._send(CODE_HTML.format(code=self.server.code))

    def log_message(self, *args):
        pass


class MockETrade(HTTPServer):
    def __init__(self, mfa=False, callback_url=None, otp="123456", code="ABC123"):
        super().__init__(("127.0.0.1", 0), MockETradeHandler)
        self.mfa, self.callback_url, self.otp, self.code = mfa, callback_url, otp, code
        self.posts = []
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)
        self.thread.start()

    @property
    def auth_url(self):
        return (
            "http://127.0.0.1:%d/e/t/etws/authorize?key=k&token=t"
            % self.server_address[1]
        )

    def close(self):
        self.shutdown()
        self.server_close()


@unittest.skipUnless(
    _playwright_available(), "Playwright with Chromium is not installed"
)
class TestHeadlessIntegration(unittest.TestCase):
    """Drives real Chromium through the mock E*TRADE pages"""

    def _oauth(self, site, **kwargs):
        kwargs.setdefault("timeout", 30)
        kwargs.setdefault("poll_interval", 0.1)
        password = kwargs.pop("password", "pw")
        oauth = headless.ETradeHeadlessOAuth(
            "key", "secret", "user", password, **kwargs
        )
        oauth.auth_token_url = site.auth_url.split("?")[0]
        return oauth

    def test_oob(self):
        site = MockETrade()
        try:
            self.assertEqual(self._oauth(site).get_verifier(site.auth_url), "ABC123")
        finally:
            site.close()
        self.assertEqual([p for p, _ in site.posts], ["/login", "/accept"])
        self.assertEqual(site.posts[1][1], {"submit": "Accept"})

    def test_login_security_code_and_displayed_verifier(self):
        site = MockETrade(code="5AB2C")
        self.addCleanup(site.close)
        source = MagicMock(return_value=" 012345 ")
        oauth = self._oauth(
            site, security_code=source, callback_url="https://myapp.invalid/etrade"
        )
        base = "http://127.0.0.1:%d" % site.server_address[1]
        oauth.req_token_url = base + "/oauth/request_token"
        oauth.access_token_url = base + "/oauth/access_token"
        tokens = oauth.authorize()
        self.assertTrue(oauth.callback_confirmed)
        self.assertIn('oauth_token="request1"', site.access_header)
        self.assertIn('oauth_verifier="5AB2C"', site.access_header)
        self.assertEqual(
            tokens, {"oauth_token": "access1", "oauth_token_secret": "secret2"}
        )
        source.assert_called_once_with()
        self.assertEqual(site.posts[0][1]["securityCode"], "012345")
        self.assertEqual([path for path, _ in site.posts], ["/login", "/accept"])

    def test_security_code_label_covers_checkbox(self):
        site = MockETrade()
        self.addCleanup(site.close)
        html = LOGIN_HTML.replace(
            '<input id="useSecurityCode"',
            '<label for="useSecurityCode">Use security code</label>'
            '<input id="useSecurityCode" style="pointer-events: none"',
        )
        oauth = self._oauth(site, security_code="012345", timeout=5)
        with patch(__name__ + ".LOGIN_HTML", html):
            self.assertEqual(oauth.get_verifier(site.auth_url), "ABC123")
        self.assertEqual(site.posts[0][1]["securityCode"], "012345")

    def test_removed_callback_uses_displayed_verifier(self):
        site = MockETrade()
        try:
            oauth = self._oauth(site, callback_url="https://myapp.invalid/etrade")
            self.assertEqual(oauth.get_verifier(site.auth_url), "ABC123")
        finally:
            site.close()
        self.assertEqual([p for p, _ in site.posts], ["/login", "/accept"])

    def test_callback_unreachable_host_is_intercepted(self):
        site = MockETrade(mfa=True, callback_url="https://myapp.invalid/etrade")
        try:
            oauth = self._oauth(
                site,
                callback_url="https://myapp.invalid/etrade",
                otp_callback=lambda: "123456",
            )
            self.assertEqual(oauth.get_verifier(site.auth_url), "ABC123")
        finally:
            site.close()
        self.assertEqual([p for p, _ in site.posts], ["/login", "/otp", "/accept"])
        self.assertEqual(site.posts[1][1]["trust"], "yes")

    def test_bad_password(self):
        site = MockETrade()
        try:
            oauth = self._oauth(site, password="wrong", timeout=15)
            with self.assertRaisesRegex(
                ETradeAuthorizationError, "credentials: Bad login"
            ):
                oauth.get_verifier(site.auth_url)
        finally:
            site.close()


if __name__ == "__main__":
    unittest.main()
