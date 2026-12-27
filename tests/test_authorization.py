#!/usr/bin/env python3
"""pyetrade authorization unit tests
TODO:
 * add more mock tests for revoke
 * add more mock tests for renew"""

import unittest
from unittest.mock import patch

from pyetrade import authorization


class TestETradeAuthorization(unittest.TestCase):
    """TestEtradeAuthorization Unit Test"""

    # Mock out OAuth1Session
    @patch("pyetrade.authorization.OAuth1Session")
    def test_get_request_token(self, MockOAuthSession):
        """test_get_request_token(self, MockOAuthSession)"""
        # Set Mock returns
        MockOAuthSession.fetch_request_token.return_value = "{'oauth_token': 'abc123'}"
        MockOAuthSession().parse_authorization_response().__getitem__.return_value = (
            "abc123"
        )
        # Setup authorization
        oauth = authorization.ETradeOAuth("xyz321", "secret")
        self.assertEqual(
            oauth.get_request_token(),
            "https://us.etrade.com/e/t/etws/authorize?key=xyz321&token=abc123",
        )
        self.assertTrue(
            MockOAuthSession().parse_authorization_response().__getitem__.called
        )

    # Mock out OAuth1Session
    @patch("pyetrade.authorization.OAuth1Session")
    def test_get_access_token(self, MockOAuthSession):
        """test_get_access_token(self, MockOAuthSession)"""
        # Set Mock returns
        MockOAuthSession().fetch_access_token.return_value = (
            "{'oauth_token': 'abc', 'oauth_token_secret': 'xyz'}"
        )
        oauth = authorization.ETradeOAuth("xyz321", "secret")
        oauth.get_request_token()
        self.assertEqual(
            oauth.get_access_token("abcxyz"),
            "{'oauth_token': 'abc', 'oauth_token_secret': 'xyz'}",
        )
        self.assertTrue(MockOAuthSession().fetch_access_token.called)


class TestETradeAccessManager(unittest.TestCase):
    @patch("pyetrade.authorization.OAuth1Session")
    def test_renew_access_token(self, MockOAuthSession):
        MockOAuthSession().fetch_access_token.return_value = (
            "{'oauth_token': 'abc', 'oauth_token_secret': 'xyz'}"
        )
        oauth = authorization.ETradeAccessManager(
            "xyz321", "secret", "abc123", "super_secret"
        )
        self.assertTrue(oauth.renew_access_token())
        self.assertTrue(MockOAuthSession().get.called)

    @patch("pyetrade.authorization.OAuth1Session")
    def test_revoke_access_token(self, MockOAuthSession):
        MockOAuthSession().fetch_access_token.return_value = (
            "{'oauth_token': 'abc', 'oauth_token_secret': 'xyz'}"
        )
        oauth = authorization.ETradeAccessManager(
            "xyz321", "secret", "abc123", "super_secret"
        )
        self.assertTrue(oauth.revoke_access_token())
        self.assertTrue(MockOAuthSession().get.called)


class TestETradeOAuthCallback(unittest.TestCase):
    """Callback URL / oauth_verifier handling"""

    def test_parse_verifier_from_url(self):
        url = "https://myapp.example.com/etrade?myapp=trading&oauth_verifier=WXYZ89"
        self.assertEqual(authorization.ETradeOAuth.parse_verifier(url), "WXYZ89")

    def test_parse_verifier_from_query_string(self):
        self.assertEqual(
            authorization.ETradeOAuth.parse_verifier(
                "?oauth_token=abc&oauth_verifier=ABCDE"
            ),
            "ABCDE",
        )
        self.assertEqual(
            authorization.ETradeOAuth.parse_verifier("oauth_verifier=ABCDE"), "ABCDE"
        )

    def test_parse_verifier_missing(self):
        with self.assertRaises(authorization.ETradeAuthorizationError):
            authorization.ETradeOAuth.parse_verifier(
                "https://myapp.example.com/etrade?oauth_token=abc"
            )
        with self.assertRaises(authorization.ETradeAuthorizationError):
            authorization.ETradeOAuth.parse_verifier(
                "https://myapp.example.com/etrade?oauth_verifier="
            )

    def test_uses_callback(self):
        self.assertFalse(authorization.ETradeOAuth("k", "s").uses_callback)
        self.assertFalse(
            authorization.ETradeOAuth("k", "s", callback_url="OOB").uses_callback
        )
        self.assertTrue(
            authorization.ETradeOAuth(
                "k", "s", callback_url="http://localhost:8080/"
            ).uses_callback
        )

    @patch("pyetrade.authorization.OAuth1Session")
    def test_callback_confirmed(self, MockOAuthSession):
        MockOAuthSession().fetch_request_token.return_value = {
            "oauth_token": "abc123",
            "oauth_token_secret": "xyz",
            "oauth_callback_confirmed": "true",
        }
        MockOAuthSession().parse_authorization_response.return_value = {
            "oauth_token": "abc123"
        }
        oauth = authorization.ETradeOAuth(
            "xyz321", "secret", callback_url="http://localhost:8080/etrade"
        )
        self.assertIsNone(oauth.callback_confirmed)
        oauth.get_request_token()
        self.assertTrue(oauth.callback_confirmed)
        MockOAuthSession.assert_called_with(
            "xyz321",
            "secret",
            callback_uri="http://localhost:8080/etrade",
            signature_type="AUTH_HEADER",
        )

    @patch("pyetrade.authorization.OAuth1Session")
    def test_callback_not_confirmed(self, MockOAuthSession):
        MockOAuthSession().fetch_request_token.return_value = {
            "oauth_token": "abc123",
            "oauth_token_secret": "xyz",
        }
        MockOAuthSession().parse_authorization_response.return_value = {
            "oauth_token": "abc123"
        }
        oauth = authorization.ETradeOAuth("xyz321", "secret")
        oauth.get_request_token()
        self.assertFalse(oauth.callback_confirmed)

    @patch("pyetrade.authorization.OAuth1Session")
    def test_get_access_token_from_callback(self, MockOAuthSession):
        MockOAuthSession().fetch_access_token.return_value = {
            "oauth_token": "abc",
            "oauth_token_secret": "xyz",
        }
        oauth = authorization.ETradeOAuth(
            "xyz321", "secret", callback_url="http://localhost:8080/etrade"
        )
        oauth.get_request_token()
        tokens = oauth.get_access_token_from_callback(
            "http://localhost:8080/etrade?oauth_verifier=CODE1"
        )
        self.assertEqual(tokens, {"oauth_token": "abc", "oauth_token_secret": "xyz"})
        self.assertEqual(MockOAuthSession()._client.client.verifier, "CODE1")


class TestETradeCallbackServer(unittest.TestCase):
    """Local callback listener"""

    def _get(self, url):
        import urllib.request
        import urllib.error

        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as err:
            return err.code, err.read().decode()

    def test_captures_verifier(self):
        with authorization.ETradeCallbackServer(port=0, path="/etrade") as server:
            self.assertTrue(server.url.startswith("http://127.0.0.1:"))
            self.assertTrue(server.url.endswith("/etrade"))
            status, body = self._get(
                server.url + "?myapp=trading&oauth_verifier=WXYZ89"
            )
            self.assertEqual(status, 200)
            self.assertIn("Authorization complete", body)
            self.assertEqual(server.wait_for_verifier(timeout=5), "WXYZ89")
            self.assertIn("oauth_verifier=WXYZ89", server.callback_response)

    def test_rejects_wrong_path_and_missing_verifier(self):
        with authorization.ETradeCallbackServer(
            port=0, path="etrade", success_html="<b>done</b>"
        ) as server:
            base = server.url[: -len("/etrade")]
            self.assertEqual(self._get(base + "/other?oauth_verifier=X")[0], 404)
            self.assertEqual(self._get(server.url + "?foo=bar")[0], 400)
            self.assertIsNone(server.verifier)
            self.assertEqual(
                self._get(server.url + "?oauth_verifier=OK")[1], "<b>done</b>"
            )
            self.assertEqual(server.wait_for_verifier(timeout=5), "OK")

    def test_wait_timeout(self):
        server = authorization.ETradeCallbackServer(port=0)
        try:
            with self.assertRaises(authorization.ETradeAuthorizationError):
                server.wait_for_verifier(timeout=0.1)
        finally:
            server.stop()
            server.stop()  # idempotent
