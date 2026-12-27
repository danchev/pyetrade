"""Browser-assisted E*TRADE OAuth 1.0a authorization

E*TRADE's OAuth flow has a step that is normally manual: a person opens the
authorization URL in a browser, logs in, approves the application and copies
the verification code (or is redirected to a registered callback URL that
carries the code). :class:`ETradeHeadlessOAuth` drives that browser step with
`Playwright <https://playwright.dev/python/>`_. For interactive login, omit
the web credentials and pass ``headless=False``. The user signs in and
pyetrade approves access and exchanges the displayed code automatically.

Install the optional dependencies once::

    pip install "pyetrade[headless]"
    playwright install chromium

Both ``oob`` and callback-URL setups are supported. With a callback URL
registered for the consumer key, the redirect is intercepted inside the
browser, so the callback host does not need to exist or be reachable.

Automatic login needs your E*TRADE web username and password (and,
if enabled, a second factor). Never commit them. Pass them from a secrets
manager or environment variables (see :meth:`ETradeHeadlessOAuth.from_env`);
``username``/``password`` may also be zero-argument callables that are only
invoked when the login form is filled.
"""

import logging
import os
import re
import time
from typing import Callable
from typing import Dict
from typing import List
from typing import Optional
from typing import Union
from urllib.parse import urlparse

from .authorization import ETradeAuthorizationError
from .authorization import ETradeOAuth

LOGGER = logging.getLogger(__name__)

Secret = Union[str, Callable[[], str]]

#: Ordered CSS selectors for each element the flow interacts with.  The first
#: selector that matches a visible element wins.  Override individual entries
#: through ``ETradeHeadlessOAuth(selectors={...})`` if E*TRADE changes markup.
DEFAULT_SELECTORS: Dict[str, List[str]] = {
    "username": ["#USER", "input[name='USER']", "input[name='user']"],
    "password": [
        "#password",
        "#PASSWORD",
        "input[name='PASSWORD']",
        "input[type='password']",
    ],
    "security_code_toggle": ["#useSecurityCode"],
    "security_code_label": ["label[for='useSecurityCode']"],
    "security_code": ["#securityCode", "input[name='securityCode']"],
    "logon": [
        "#mfaLogonButton",
        "#logon_button",
        "button[type='submit']",
        "input[type='submit']",
    ],
    "accept": [
        "#acceptSubmit",
        "input[name='submit'][value='Accept']",
        "input[type='submit'][value='Accept']",
        "button:text-is('Accept')",
    ],
    "decline": ["input[value='Decline']"],
    "verifier": [
        "div[style*='text-align:center'] > input[type='text']",
        "div[style*='text-align:center'] input",
        "input[type='text'][readonly]",
        "input[type='text']",
    ],
    "otp_code": [
        "#verificationCode",
        "input[name='verificationCode']",
        "input[autocomplete='one-time-code']",
    ],
    "otp_send": [
        "#sendOTPCodeBtn",
        "button:has-text('Send code')",
        "button:has-text('Send Code')",
    ],
    "otp_trust": [
        "fieldset > div:nth-child(1) > label",
        "label:has-text('Trust this')",
    ],
    "otp_submit": [
        "button:has-text('Continue')",
        "button:has-text('Verify')",
        "button:has-text('Submit')",
        "button[type='submit']:not(#sendOTPCodeBtn)",
    ],
    "error": [
        ".error",
        ".alert-danger",
        "[role='alert']",
        "#errorMessage",
        ".errorMsg",
    ],
}

#: Generic desktop user agent used when running headless, because the default
#: headless Chromium user agent advertises itself as "HeadlessChrome".
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
)

_SUCCESS_HTML = "<html><body><h1>pyetrade</h1><p>Authorization complete. You may close this window.</p></body></html>"
_VERIFIER_RE = re.compile(r"^[A-Za-z0-9]{3,}$")


def _resolve(secret: Optional[Secret]) -> Optional[str]:
    return secret() if callable(secret) else secret


class ETradeHeadlessOAuth(ETradeOAuth):
    """:description: Performs OAuth 1.0a authorization with a browser.

    Extends :class:`~pyetrade.authorization.ETradeOAuth` with
    :meth:`authorize`, which drives the E*TRADE login / approve pages in a
    browser and returns the access tokens.

    :param consumer_key: Client key provided by Etrade
    :type consumer_key: str, required
    :param consumer_secret: Client secret provided by Etrade
    :type consumer_secret: str, required
    :param username: E*TRADE web user ID, or a callable returning it.
        Omit both username and password with headless=False to sign in manually.
    :type username: str or callable, optional
    :param password: E*TRADE web password, or a callable returning it
    :type password: str or callable, optional
    :param security_code: Current six-digit security code or a callable returning
        it for the login form. Use otp_callback for a separate challenge after login.
    :type security_code: str or callable, optional
    :param callback_url: Callback URL registered with E*TRADE, defaults to "oob"
    :type callback_url: str, optional
    :param totp_secret: Base32 secret of the authenticator app registered with
        E*TRADE; used to answer the two-factor prompt automatically
    :type totp_secret: str or callable, optional
    :param otp_callback: Zero-argument callable returning the one-time code
        (e.g. read from SMS/email) when the two-factor prompt appears and no
        ``totp_secret`` is configured
    :type otp_callback: callable, optional
    :param trust_device: Tick "trust this device" on the two-factor page so
        E*TRADE stops asking when ``user_data_dir`` is reused, defaults to True
    :type trust_device: bool, optional
    :param headless: Run the browser without a window, defaults to True
    :type headless: bool, optional
    :param browser: Playwright browser type: chromium, firefox or webkit
    :type browser: str, optional
    :param browser_channel: Playwright channel, e.g. "chrome" to use an
        installed Google Chrome instead of the bundled Chromium
    :type browser_channel: str, optional
    :param user_data_dir: Persistent browser profile directory. Reusing it
        keeps E*TRADE's "trusted device" cookie between runs
    :type user_data_dir: str, optional
    :param user_agent: Browser user agent; defaults to a desktop Chrome UA
        when headless, otherwise the browser default
    :type user_agent: str, optional
    :param timeout: Overall seconds allowed for the browser flow, defaults to 90
    :type timeout: float, optional
    :param poll_interval: Seconds between page-state checks, defaults to 0.5
    :type poll_interval: float, optional
    :param slow_mo: Milliseconds to slow each browser action (debugging)
    :type slow_mo: int, optional
    :param selectors: Overrides for :data:`DEFAULT_SELECTORS` entries
    :type selectors: dict, optional
    :param screenshot_on_error: File path to save a screenshot when the flow fails
    :type screenshot_on_error: str, optional
    :EtradeRef: https://developer.etrade.com/getting-started/developer-guides
    """

    def __init__(
        self,
        consumer_key: str,
        consumer_secret: str,
        username: Optional[Secret] = None,
        password: Optional[Secret] = None,
        callback_url: str = "oob",
        totp_secret: Optional[Secret] = None,
        otp_callback: Optional[Callable[[], str]] = None,
        trust_device: bool = True,
        headless: bool = True,
        browser: str = "chromium",
        browser_channel: Optional[str] = None,
        user_data_dir: Optional[str] = None,
        user_agent: Optional[str] = None,
        timeout: float = 90.0,
        poll_interval: float = 0.5,
        slow_mo: int = 0,
        selectors: Optional[Dict[str, Union[str, List[str]]]] = None,
        screenshot_on_error: Optional[str] = None,
        security_code: Optional[Secret] = None,
    ):
        super().__init__(consumer_key, consumer_secret, callback_url)
        if (username is None) != (password is None) or (headless and username is None):
            raise ValueError(
                "Provide both username and password or omit both with headless=False"
            )
        self.username = username
        self.password = password
        self.security_code = security_code
        self.totp_secret = totp_secret
        self.otp_callback = otp_callback
        self.trust_device = trust_device
        self.headless = headless
        self.browser = browser
        self.browser_channel = browser_channel
        self.user_data_dir = user_data_dir
        self.user_agent = user_agent
        self.timeout = timeout
        self.poll_interval = poll_interval
        self.slow_mo = slow_mo
        self.screenshot_on_error = screenshot_on_error
        self.selectors: Dict[str, List[str]] = {
            k: list(v) for k, v in DEFAULT_SELECTORS.items()
        }
        for key, value in (selectors or {}).items():
            self.selectors[key] = [value] if isinstance(value, str) else list(value)
        self.verifier: Optional[str] = None
        self._sync_api = None

    @classmethod
    def from_env(cls, prefix: str = "ETRADE_", **kwargs) -> "ETradeHeadlessOAuth":
        """:description: Builds an instance from environment variables.

        Reads ``<prefix>CONSUMER_KEY``, ``<prefix>CONSUMER_SECRET``,
        ``<prefix>USERNAME``, ``<prefix>PASSWORD`` and optionally
        ``<prefix>CALLBACK_URL`` and ``<prefix>TOTP_SECRET``. With ``headless=False``,
        omit both web credentials to sign in manually.

        :param prefix: Environment variable prefix, defaults to ``"ETRADE_"``
        :type prefix: str, optional
        :param kwargs: Passed through to the constructor
        :return: Configured instance
        :rtype: ETradeHeadlessOAuth
        :raises KeyError: if a required variable is missing
        """

        def required(name: str) -> str:
            value = os.environ.get(prefix + name)
            if not value:
                raise KeyError("Environment variable %s%s is required" % (prefix, name))
            return value

        kwargs.setdefault(
            "callback_url", os.environ.get(prefix + "CALLBACK_URL") or "oob"
        )
        kwargs.setdefault("totp_secret", os.environ.get(prefix + "TOTP_SECRET") or None)
        key = required("CONSUMER_KEY")
        secret = required("CONSUMER_SECRET")
        if kwargs.get("headless", True):
            username = required("USERNAME")
            password = required("PASSWORD")
        else:
            username = os.environ.get(prefix + "USERNAME")
            password = os.environ.get(prefix + "PASSWORD")
        return cls(key, secret, username, password, **kwargs)

    # ------------------------------------------------------------------ public
    def authorize(self) -> dict:
        """:description: Runs the complete OAuth flow and returns access tokens.

        Equivalent to :meth:`get_request_token`, the browser authorization
        step and :meth:`get_access_token`.

        :return: OAuth access tokens (``oauth_token``, ``oauth_token_secret``)
        :rtype: dict
        :raises ETradeAuthorizationError: if login, two-factor or approval fails
        """

        auth_url = self.get_request_token()
        verifier = self.get_verifier(auth_url)
        return self.get_access_token(verifier)

    def get_verifier(self, auth_url: str) -> str:
        """:description: Obtains the verification code by driving the browser.

        :param auth_url: Authorization URL from :meth:`get_request_token`
        :type auth_url: str, required
        :return: The verification code
        :rtype: str
        :raises ETradeAuthorizationError: if the flow cannot be completed
        """

        self._sync_api = self._import_playwright()
        self.verifier = None
        with self._sync_api.sync_playwright() as playwright:
            browser, context = self._launch(playwright)
            page = context.pages[0] if context.pages else context.new_page()
            try:
                self.verifier = self._run_flow(page, auth_url)
            except Exception:
                self._save_screenshot(page)
                raise
            finally:
                context.close()
                if browser is not None:
                    browser.close()
        return self.verifier

    # ----------------------------------------------------------------- browser
    @staticmethod
    def _import_playwright():
        try:
            from playwright import sync_api
        except ImportError as exc:  # pragma: no cover - exercised via patching
            raise ImportError(
                "ETradeHeadlessOAuth requires Playwright. Install with "
                "'pip install \"pyetrade[headless]\"' and run 'playwright install chromium'."
            ) from exc
        return sync_api

    def _launch(self, playwright):
        browser_type = getattr(playwright, self.browser)
        launch_kwargs = {"headless": self.headless, "slow_mo": self.slow_mo}
        if self.browser_channel:
            launch_kwargs["channel"] = self.browser_channel
        if self.browser == "chromium":
            launch_kwargs["args"] = ["--disable-blink-features=AutomationControlled"]
        context_kwargs = {"locale": "en-US", "viewport": {"width": 1280, "height": 900}}
        user_agent = self.user_agent or (DEFAULT_USER_AGENT if self.headless else None)
        if user_agent:
            context_kwargs["user_agent"] = user_agent
        if self.user_data_dir:
            browser = None
            context = browser_type.launch_persistent_context(
                self.user_data_dir, **launch_kwargs, **context_kwargs
            )
        else:
            browser = browser_type.launch(**launch_kwargs)
            context = browser.new_context(**context_kwargs)
        context.set_default_timeout(self.timeout * 1000)
        return browser, context

    def _save_screenshot(self, page):
        if not self.screenshot_on_error:
            return
        try:
            page.screenshot(path=self.screenshot_on_error, full_page=True)
            LOGGER.info("saved screenshot to %s", self.screenshot_on_error)
        except Exception as exc:  # pragma: no cover - best effort
            LOGGER.warning("could not save screenshot: %s", exc)

    # -------------------------------------------------------------------- flow
    def _run_flow(self, page, auth_url: str) -> str:
        captured: Dict[str, str] = {}
        if self.uses_callback:
            self._intercept_callback(page, captured)
        try:
            page.goto(auth_url, wait_until="domcontentloaded")
        except self._sync_api.Error as exc:
            # Playwright includes the full request-token URL in navigation errors.
            error = re.search(r"net::ERR_[A-Z0-9_]+", str(exc))
            reason = error.group() if error else type(exc).__name__
            hint = (
                " Try headless=False or another installed browser."
                if self.headless
                else ""
            )
            raise ETradeAuthorizationError(
                f"Could not open E*TRADE authorization page ({reason}).{hint}"
            ) from None

        origin = urlparse(self.auth_token_url)
        deadline = time.monotonic() + self.timeout
        login_submitted = otp_sent = otp_submitted = accepted = False
        while time.monotonic() < deadline:
            if "verifier" in captured:
                return captured["verifier"]
            current = urlparse(page.url)
            if self.uses_callback and "oauth_verifier=" in current.query:
                if self._matches_callback(page.url):
                    return self.parse_verifier(page.url)
            if (current.scheme, current.netloc) != (origin.scheme, origin.netloc):
                raise ETradeAuthorizationError(
                    "Unexpected E*TRADE authorization origin"
                )
            if accepted:
                verifier = self._read_verifier(page)
                if verifier:
                    return verifier
                page.wait_for_timeout(self.poll_interval * 1000)
                continue

            accept = self._locator(page, "accept")
            if accept is not None:
                LOGGER.debug("approving application access")
                accept.click()
                accepted = True
                self._settle(page)
            elif self.username is None:
                # Leave login and all MFA prompts to the user in the visible browser.
                page.wait_for_timeout(self.poll_interval * 1000)
            elif self._locator(page, "otp_code") is not None and not otp_submitted:
                otp_sent = self._submit_otp(page, otp_sent)
                otp_submitted = True
                self._settle(page)
            elif self._locator(page, "otp_send") is not None and not otp_sent:
                LOGGER.debug("requesting one-time code")
                self._locator(page, "otp_send").click()
                otp_sent = True
                self._settle(page)
            elif self._locator(page, "username") is not None:
                if login_submitted:
                    error = self._error_suffix(page)
                    if error:
                        raise ETradeAuthorizationError(
                            "E*TRADE did not accept the login credentials" + error
                        )
                    page.wait_for_timeout(self.poll_interval * 1000)
                    continue
                self._login(page)
                login_submitted = True
            else:
                page.wait_for_timeout(self.poll_interval * 1000)

        raise ETradeAuthorizationError(
            "Timed out after %ss waiting for E*TRADE authorization%s"
            % (self.timeout, self._error_suffix(page))
        )

    def _matches_callback(self, url: str) -> bool:
        target = urlparse(self.callback_url)
        parsed = urlparse(url)
        return (
            parsed.scheme == target.scheme
            and parsed.netloc == target.netloc
            and parsed.path.rstrip("/") == target.path.rstrip("/")
        )

    def _intercept_callback(self, page, captured: Dict[str, str]):
        def capture(url: str) -> bool:
            if "verifier" in captured:
                return True
            try:
                captured["verifier"] = self.parse_verifier(url)
            except ETradeAuthorizationError:
                return False
            LOGGER.debug("captured verifier from callback redirect")
            return True

        def handle(route, *_):
            # Direct navigations to the callback URL are answered locally, so
            # the callback host does not have to exist.
            if capture(route.request.url):
                route.fulfill(status=200, content_type="text/html", body=_SUCCESS_HTML)
            else:
                route.fulfill(
                    status=400,
                    content_type="text/html",
                    body="<h1>Missing oauth_verifier</h1>",
                )

        def on_request(request):
            # Playwright does not route requests that result from an HTTP
            # redirect (E*TRADE answers the approval POST with a 302), but it
            # still emits them as request events, so capture the URL here too.
            if self._matches_callback(request.url):
                capture(request.url)

        page.route(self._matches_callback, handle)
        page.on("request", on_request)

    def _login(self, page):
        LOGGER.debug("submitting login form")
        self._locator(page, "username").fill(_resolve(self.username))
        password = self._locator(page, "password")
        if password is None:
            raise ETradeAuthorizationError(
                "Login page has no password field" + self._error_suffix(page)
            )
        password.fill(_resolve(self.password))
        if self.security_code is not None:
            self._fill_security_code(page)
        logon = self._locator(page, "logon")
        if logon is not None:
            logon.click()
        else:
            password.press("Enter")
        self._settle(page)

    def _fill_security_code(self, page):
        field = self._locator(page, "security_code")
        if field is None:
            toggle = self._locator(page, "security_code_toggle")
            if toggle is None:
                raise ETradeAuthorizationError("Login page has no security code field")
            # E*TRADE's label can cover the checkbox and receive its clicks.
            label = self._locator(page, "security_code_label")
            if label is None:
                toggle.check()
            elif not toggle.is_checked():
                label.click()
            field = page.locator(", ".join(self.selectors["security_code"])).first
            field.wait_for(state="visible")
        code = (_resolve(self.security_code) or "").strip()
        if not re.fullmatch(r"[0-9]{6}", code):
            raise ETradeAuthorizationError("Expected a six-digit login security code")
        field.fill(code)

    def _submit_otp(self, page, otp_sent: bool) -> bool:
        totp_secret = _resolve(self.totp_secret)
        if totp_secret:
            code = self._totp_code(totp_secret)
        elif self.otp_callback is not None:
            if not otp_sent and self._locator(page, "otp_send") is not None:
                LOGGER.debug("requesting one-time code")
                self._locator(page, "otp_send").click()
                otp_sent = True
                self._settle(page)
            code = self.otp_callback()
        else:
            raise ETradeAuthorizationError(
                "E*TRADE requires a one-time code; configure totp_secret or otp_callback"
            )
        LOGGER.debug("submitting one-time code")
        self._locator(page, "otp_code").fill(str(code).strip())
        trust = self._locator(page, "otp_trust") if self.trust_device else None
        if trust is not None:
            trust.click()
        submit = self._locator(page, "otp_submit")
        if submit is not None:
            submit.click()
        else:
            self._locator(page, "otp_code").press("Enter")
        return otp_sent

    @staticmethod
    def _totp_code(secret: str) -> str:
        try:
            import pyotp
        except ImportError as exc:  # pragma: no cover - exercised via patching
            raise ImportError(
                "totp_secret requires pyotp. Install with 'pip install \"pyetrade[headless]\"'."
            ) from exc
        return pyotp.TOTP(secret).now()

    def _read_verifier(self, page) -> Optional[str]:
        # The displayed verifier can be an editable text input.
        # Make sure we are not looking at a login form.
        if self._locator(page, "username") is not None:
            return None
        element = self._locator(page, "verifier")
        if element is None:
            return None
        value = (element.input_value() or "").strip()
        if _VERIFIER_RE.match(value):
            return value
        LOGGER.debug("ignoring non-verifier input")
        return None

    # ----------------------------------------------------------------- helpers
    def _locator(self, page, key: str):
        """Return the first visible locator for ``key`` or None."""
        for selector in self.selectors.get(key, []):
            try:
                locator = page.locator(selector).first
                if locator.count() and locator.is_visible():
                    return locator
            except Exception as exc:  # page navigating; try again next poll
                LOGGER.debug("locator %r unavailable: %s", selector, exc)
        return None

    def _settle(self, page):
        """Give the page a moment to navigate after an action."""
        try:
            page.wait_for_load_state(
                "networkidle", timeout=min(self.timeout, 15) * 1000
            )
        except Exception as exc:  # timeouts here are not fatal
            LOGGER.debug("page did not settle: %s", exc)
        page.wait_for_timeout(self.poll_interval * 1000)

    def _error_suffix(self, page) -> str:
        element = self._locator(page, "error")
        if element is None:
            return ""
        try:
            text = " ".join(element.inner_text().split())
        except Exception:  # pragma: no cover - best effort
            return ""
        return ": %s" % text if text else ""


def authorize(
    consumer_key: str,
    consumer_secret: str,
    username: Optional[Secret] = None,
    password: Optional[Secret] = None,
    **kwargs,
) -> dict:
    """:description: One-call headless authorization returning access tokens.

    :param consumer_key: Client key provided by Etrade
    :param consumer_secret: Client secret provided by Etrade
    :param username: E*TRADE web user ID (or callable)
    :param password: E*TRADE web password (or callable)
    :param kwargs: Passed through to :class:`ETradeHeadlessOAuth`
    :return: OAuth access tokens
    :rtype: dict
    """

    return ETradeHeadlessOAuth(
        consumer_key, consumer_secret, username, password, **kwargs
    ).authorize()
