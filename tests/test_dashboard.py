import unittest
from pathlib import Path
from unittest import mock

import sys
sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))

import dashboard as D


class TestAuthOk(unittest.TestCase):
    TOKEN = "s3cret-token"

    def test_no_token_configured_allows_all(self):
        self.assertTrue(D.auth_ok(None, None))
        self.assertTrue(D.auth_ok("", "anything=1"))

    def test_query_token_matches(self):
        self.assertTrue(D.auth_ok(self.TOKEN, None, query_token=self.TOKEN))

    def test_header_token_matches(self):
        self.assertTrue(D.auth_ok(self.TOKEN, None, header_token=self.TOKEN))

    def test_cookie_is_valid_for_seven_days(self):
        cookie = f"other=1; {D.AUTH_COOKIE}={D._auth_cookie_value(self.TOKEN, 1000)}"
        self.assertTrue(D.auth_ok(self.TOKEN, cookie, now=1000 + D.AUTH_MAX_AGE))
        self.assertFalse(D.auth_ok(self.TOKEN, cookie, now=1001 + D.AUTH_MAX_AGE))
        self.assertFalse(D.auth_ok(self.TOKEN, cookie, now=999))

    def test_wrong_credentials_rejected(self):
        self.assertFalse(D.auth_ok(self.TOKEN, None))
        self.assertFalse(D.auth_ok(self.TOKEN, None, query_token="wrong"))
        self.assertFalse(D.auth_ok(self.TOKEN, f"{D.AUTH_COOKIE}=deadbeef"))
        # cookie 里放原始令牌不行——cookie 存的是限时签名
        self.assertFalse(D.auth_ok(self.TOKEN, f"{D.AUTH_COOKIE}={self.TOKEN}"))
        self.assertFalse(D.auth_ok(self.TOKEN, f"{D.AUTH_COOKIE}={D._auth_cookie_value('wrong', 1000)}", now=1000))


class TestPublicBindGuard(unittest.TestCase):
    def test_public_host_without_token_dies(self):
        with mock.patch.dict(D.os.environ, {}, clear=True), \
             self.assertRaises(SystemExit):
            D.run(port=0, open_browser=False, host="0.0.0.0", token=None)


if __name__ == "__main__":
    unittest.main()
