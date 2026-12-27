"""Authorization - ETrade Authorization API Calls

TODO:
 * Catch events

"""

import logging
import threading
from http.server import BaseHTTPRequestHandler
from http.server import HTTPServer
from typing import Optional
from urllib.parse import parse_qs
from urllib.parse import urlparse

from requests_oauthlib import OAuth1Session

# Set up logging
LOGGER = logging.getLogger(__name__)


class ETradeAuthorizationError(Exception):
    """:description: Raised when the OAuth authorization flow cannot be completed."""


class ETradeOAuth(object):
    """:description: Performs authorization for OAuth 1.0a

    :param consumer_key: Client key provided by Etrade
    :type consumer_key: str, required
    :param consumer_secret: Client secret provided by Etrade
    :type consumer_secret: str, required
    :param callback_url: Callback URL passed to OAuth mod, defaults to "oob".
        When E*TRADE has a callback URL configured for the consumer key, the
        user is redirected there after approving the request with the
        verification code appended as ``oauth_verifier``.
    :type callback_url: str, optional
    :EtradeRef: https://apisb.etrade.com/docs/api/authorization/request_token.html
    """

    def __init__(
        self, consumer_key: str, consumer_secret: str, callback_url: str = "oob"
    ):
        self.consumer_key = consumer_key
        self.consumer_secret = consumer_secret
        self.base_url_prod = r"https://api.etrade.com"
        self.base_url_dev = r"https://apisb.etrade.com"
        self.req_token_url = r"https://api.etrade.com/oauth/request_token"
        self.auth_token_url = r"https://us.etrade.com/e/t/etws/authorize"
        self.access_token_url = r"https://api.etrade.com/oauth/access_token"
        self.callback_url = callback_url
        self.callback_confirmed: Optional[bool] = None
        self.access_token = None
        self.resource_owner_key = None

    @property
    def uses_callback(self) -> bool:
        """:description: True when a real callback URL (not "oob") is configured.

        :rtype: bool
        """
        return bool(self.callback_url) and self.callback_url.lower() != "oob"

    def get_request_token(self) -> str:
        """:description: Obtains the token URL from Etrade.

        :param None: Takes no parameters
        :return: Formatted Authorization URL (Access this to obtain taken)
        :rtype: str
        :EtradeRef: https://apisb.etrade.com/docs/api/authorization/request_token.html
        """

        # Set up session
        self.session = OAuth1Session(
            self.consumer_key,
            self.consumer_secret,
            callback_uri=self.callback_url,
            signature_type="AUTH_HEADER",
        )
        # get request token
        request_token = self.session.fetch_request_token(self.req_token_url)
        # E*TRADE can confirm the callback even when it displays a code.
        confirmed = None
        if hasattr(request_token, "get"):
            confirmed = request_token.get("oauth_callback_confirmed")
        self.callback_confirmed = str(confirmed).lower() == "true"
        # get authorization url
        # etrade format: url?key&token
        authorization_url = self.session.authorization_url(self.auth_token_url)
        akey = self.session.parse_authorization_response(authorization_url)
        # store oauth_token
        self.resource_owner_key = akey["oauth_token"]
        formated_auth_url = "%s?key=%s&token=%s" % (
            self.auth_token_url,
            self.consumer_key,
            akey["oauth_token"],
        )
        LOGGER.debug(formated_auth_url)

        return formated_auth_url

    def get_access_token(self, verifier: str) -> dict:
        """:description: Obtains access token. Requires token URL from :class:`get_request_token`

        :param verifier: OAuth Verification Code from Etrade
        :type verifier: str, required
        :return: OAuth access tokens
        :rtype: dict
        :EtradeRef: https://apisb.etrade.com/docs/api/authorization/get_access_token.html
        """

        # Set verifier
        self.session._client.client.verifier = verifier
        # Get access token
        self.access_token = self.session.fetch_access_token(self.access_token_url)
        LOGGER.debug(self.access_token)

        return self.access_token

    @staticmethod
    def parse_verifier(callback_response: str) -> str:
        """:description: Extracts ``oauth_verifier`` from a callback redirect.

        E*TRADE redirects the user to the configured callback URL with the
        verification code appended, e.g.
        ``https://myapp.example.com/etrade?oauth_verifier=WXYZ89``.

        :param callback_response: Full redirect URL, or just its query string
        :type callback_response: str, required
        :return: The verification code
        :rtype: str
        :raises ETradeAuthorizationError: if no ``oauth_verifier`` is present
        :EtradeRef: https://developer.etrade.com/getting-started/developer-guides
        """

        parsed = urlparse(callback_response)
        query = parsed.query if parsed.query else callback_response.lstrip("?")
        verifier = parse_qs(query).get("oauth_verifier")
        if not verifier or not verifier[0]:
            raise ETradeAuthorizationError(
                "No oauth_verifier found in callback response: %r" % callback_response
            )
        return verifier[0]

    def get_access_token_from_callback(self, callback_response: str) -> dict:
        """:description: Obtains access token from the callback redirect URL.

        Convenience wrapper around :meth:`parse_verifier` and
        :meth:`get_access_token`.

        :param callback_response: Redirect URL E*TRADE sent the user to
        :type callback_response: str, required
        :return: OAuth access tokens
        :rtype: dict
        """

        return self.get_access_token(self.parse_verifier(callback_response))


class _CallbackHandler(BaseHTTPRequestHandler):
    """HTTP handler that captures ``oauth_verifier`` from the callback query."""

    server: "ETradeCallbackServer"

    def do_GET(self):  # noqa: N802 - name mandated by BaseHTTPRequestHandler
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        verifier = params.get("oauth_verifier", [None])[0]
        expected_path = self.server.path.rstrip("/") or "/"
        if parsed.path.rstrip("/") not in ("", expected_path.rstrip("/")):
            self._respond(404, "<h1>Not found</h1>")
            return
        if not verifier:
            self._respond(400, "<h1>Missing oauth_verifier</h1>")
            return
        self.server.set_result(verifier, self.path)
        self._respond(200, self.server.success_html)

    def _respond(self, status: int, body: str):
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):  # noqa: A002 - signature from base class
        LOGGER.debug("callback server: " + format, *args)


class ETradeCallbackServer(HTTPServer):
    """:description: Local HTTP listener that receives the E*TRADE callback redirect.

    Register ``http://<host>:<port><path>`` as the callback URL for your
    consumer key with E*TRADE and pass the same value as ``callback_url`` to
    :class:`ETradeOAuth`. After the user approves the request in the browser,
    E*TRADE redirects them here and the verification code is captured without
    any copy/paste::

        with pyetrade.ETradeCallbackServer(port=8080, path="/etrade") as server:
            oauth = pyetrade.ETradeOAuth(key, secret, callback_url=server.url)
            webbrowser.open(oauth.get_request_token())
            verifier = server.wait_for_verifier(timeout=300)
        tokens = oauth.get_access_token(verifier)

    :param host: Interface to bind, defaults to 127.0.0.1
    :type host: str, optional
    :param port: TCP port to bind, defaults to 8080 (0 picks a free port)
    :type port: int, optional
    :param path: URL path E*TRADE redirects to, defaults to "/"
    :type path: str, optional
    :param success_html: HTML shown to the user once the code is captured
    :type success_html: str, optional
    """

    allow_reuse_address = True

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8080,
        path: str = "/",
        success_html: Optional[str] = None,
    ):
        self.path = path if path.startswith("/") else "/" + path
        self.success_html = success_html or (
            "<html><body><h1>pyetrade</h1>"
            "<p>Authorization complete. You may close this window.</p>"
            "</body></html>"
        )
        self._result = threading.Event()
        self.verifier: Optional[str] = None
        self.callback_response: Optional[str] = None
        self._thread: Optional[threading.Thread] = None
        super().__init__((host, port), _CallbackHandler)

    @property
    def url(self) -> str:
        """:description: The callback URL this server listens on.

        :rtype: str
        """
        host, port = self.server_address[:2]
        return "http://%s:%d%s" % (host, port, self.path)

    def set_result(self, verifier: str, callback_response: str):
        """:description: Records the captured verifier (called by the handler)."""
        self.verifier = verifier
        self.callback_response = callback_response
        self._result.set()

    def start(self) -> "ETradeCallbackServer":
        """:description: Starts serving in a background thread.

        :return: self, for chaining
        """
        if self._thread is None:
            self._thread = threading.Thread(
                target=self.serve_forever, name="pyetrade-callback", daemon=True
            )
            self._thread.start()
            LOGGER.debug("callback server listening on %s", self.url)
        return self

    def stop(self):
        """:description: Stops the background server and releases the port."""
        if self._thread is not None:
            self.shutdown()
            self._thread.join()
            self._thread = None
        self.server_close()

    def wait_for_verifier(self, timeout: Optional[float] = 300) -> str:
        """:description: Blocks until E*TRADE redirects the user here.

        :param timeout: Seconds to wait, defaults to 300 (None waits forever)
        :type timeout: float, optional
        :return: The verification code
        :rtype: str
        :raises ETradeAuthorizationError: if no callback arrives in time
        """
        self.start()
        if not self._result.wait(timeout):
            raise ETradeAuthorizationError(
                "Timed out after %ss waiting for E*TRADE callback on %s"
                % (timeout, self.url)
            )
        return self.verifier

    def __enter__(self) -> "ETradeCallbackServer":
        return self.start()

    def __exit__(self, *exc_info):
        self.stop()


class ETradeAccessManager(object):
    """:description: Renews and revokes ETrade OAuth access tokens

    :param client_key: Client key provided by Etrade
    :type client_key: str, required
    :param client_secret: Client secret provided by Etrade
    :type client_secret: str, required
    :param resource_owner_key: Resource key from :class:`ETradeOAuth`
    :type resource_owner_key: str, required
    :param resource_owner_secret: Resource secret from :class:`ETradeOAuth`
    :type resource_owner_secret: str, required
    :EtradeRef: https://apisb.etrade.com/docs/api/authorization/renew_access_token.html
    """

    def __init__(
        self,
        client_key: str,
        client_secret: str,
        resource_owner_key: str,
        resource_owner_secret: str,
    ):
        self.client_key = client_key
        self.client_secret = client_secret
        self.resource_owner_key = resource_owner_key
        self.resource_owner_secret = resource_owner_secret
        self.renew_access_token_url = r"https://api.etrade.com/oauth/renew_access_token"
        self.revoke_access_token_url = (
            r"https://api.etrade.com/oauth/revoke_access_token"
        )
        self.session = OAuth1Session(
            self.client_key,
            self.client_secret,
            self.resource_owner_key,
            self.resource_owner_secret,
            signature_type="AUTH_HEADER",
        )

    def renew_access_token(self) -> bool:
        """:description: Renews access tokens obtained from :class:`ETradeOAuth`

        :param None: Takes no parameters
        :return: Success or failure
        :rtype: bool (True or False)
        :EtradeRef: https://apisb.etrade.com/docs/api/authorization/renew_access_token.html
        """

        resp = self.session.get(self.renew_access_token_url)
        resp.raise_for_status()

        LOGGER.debug(resp.text)

        return True

    def revoke_access_token(self) -> bool:
        """:description: Revokes access tokens obtained from :class:`ETradeOAuth`

        :param None: Takes no parameters
        :return: Success or failure
        :rtype: bool (True or False)
        :EtradeRef: https://apisb.etrade.com/docs/api/authorization/revoke_access_token.html
        """

        resp = self.session.get(self.revoke_access_token_url)
        resp.raise_for_status()

        LOGGER.debug(resp.text)

        return True
