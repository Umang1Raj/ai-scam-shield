import unittest
from fastapi import Response

from app.api.v1.auth import _set_auth_cookie
from app.config import Settings, validate_production_settings


class TestProductionCookieConfig(unittest.TestCase):
    def test_samesite_none_requires_cookie_secure(self) -> None:
        bad = Settings(
            ENVIRONMENT="development",
            COOKIE_SAMESITE="none",
            COOKIE_SECURE=False,
        )
        with self.assertRaises(RuntimeError):
            validate_production_settings(bad)

    def test_valid_production_settings_pass(self) -> None:
        good = Settings(
            ENVIRONMENT="production",
            JWT_SECRET_KEY="a" * 32,
            COOKIE_SAMESITE="none",
            COOKIE_SECURE=True,
        )
        validate_production_settings(good)

    def test_set_auth_cookie_uses_httponly_and_configured_samesite(self) -> None:
        resp = Response()
        _set_auth_cookie(resp, "sample.jwt.token")
        header = resp.headers.get("set-cookie", "")
        self.assertIn("HttpOnly", header)
        self.assertIn("SameSite=lax", header)


if __name__ == "__main__":
    unittest.main()
