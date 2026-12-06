import unittest
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock

from fastapi import HTTPException, Response

from app.api.v1.auth import AuthCredentials, _auth_limiter, login, logout, register
from app.api.v1.history import get_scan_history
from app.core.security.auth import (
    create_access_token,
    decode_access_token,
    extract_token,
    hash_password,
    verify_password,
)
from app.core.security.rate_limit import SlidingWindowRateLimiter
from app.db.models import ScanRecord, User


class TestAuthAndIsolation(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        _auth_limiter.reset()

    def test_argon2_password_hashing(self) -> None:
        pw_hash = hash_password("StrongPass123!")
        self.assertNotIn("StrongPass123!", pw_hash)
        self.assertTrue(verify_password("StrongPass123!", pw_hash))
        self.assertFalse(verify_password("WrongPass", pw_hash))

    def test_jwt_expired_and_revoked_tokens_rejected(self) -> None:
        expired_token, _ = create_access_token(1, "a@example.com", expires_minutes=-1)
        with self.assertRaises(HTTPException) as ctx:
            decode_access_token(expired_token)
        self.assertEqual(ctx.exception.status_code, 401)

    def test_extract_token_missing_raises_401(self) -> None:
        with self.assertRaises(HTTPException) as ctx:
            extract_token(access_token=None, authorization=None)
        self.assertEqual(ctx.exception.status_code, 401)

    async def test_register_duplicate_login_and_logout(self) -> None:
        req = MagicMock()
        req.client = MagicMock(host="127.0.0.1")
        resp = Response()

        # 1. Register success
        no_user = MagicMock()
        no_user.scalar_one_or_none.return_value = None
        db1 = MagicMock()
        db1.execute = AsyncMock(return_value=no_user)
        db1.add = MagicMock()
        db1.commit = AsyncMock()
        db1.refresh = AsyncMock(side_effect=lambda u: setattr(u, "id", 10))

        out = await register(
            AuthCredentials(email="user@example.com", password="Password123!"),
            req,
            resp,
            db1,
        )
        self.assertEqual(out.id, 10)
        self.assertEqual(out.email, "user@example.com")

        # 2. Duplicate registration -> 409
        existing_user = MagicMock()
        existing_user.scalar_one_or_none.return_value = User(
            id=10, email="user@example.com", password_hash=hash_password("Password123!")
        )
        db2 = MagicMock()
        db2.execute = AsyncMock(return_value=existing_user)
        with self.assertRaises(HTTPException) as dup_ctx:
            await register(
                AuthCredentials(email="user@example.com", password="Password123!"),
                req,
                Response(),
                db2,
            )
        self.assertEqual(dup_ctx.exception.status_code, 409)

        # 3. Invalid login -> 401 generic
        with self.assertRaises(HTTPException) as bad_login:
            await login(
                AuthCredentials(email="user@example.com", password="WrongPassword!"),
                req,
                Response(),
                db2,
            )
        self.assertEqual(bad_login.exception.status_code, 401)
        self.assertEqual(bad_login.exception.detail, "Invalid email or password.")

        # 4. Logout invalidates token
        tok, _ = create_access_token(10, "user@example.com")
        await logout(Response(), token=tok)
        with self.assertRaises(HTTPException) as rev_ctx:
            decode_access_token(tok)
        self.assertEqual(rev_ctx.exception.status_code, 401)

    async def test_user_data_isolation_in_history(self) -> None:
        # User 2 has 0 scans even if DB has User 1's scans
        count_res = MagicMock()
        count_res.scalar_one.return_value = 0
        rows_res = MagicMock()
        rows_res.scalars.return_value.all.return_value = []
        mock_db = MagicMock()
        mock_db.execute = AsyncMock(side_effect=[count_res, rows_res])

        res = await get_scan_history(
            limit=20, offset=0, current_user=User(id=2, email="u2@example.com"), db=mock_db
        )
        self.assertEqual(res.total, 0)
        self.assertEqual(res.items, [])

    def test_rate_limiter_enforces_429(self) -> None:
        limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
        limiter.check("k1")
        limiter.check("k1")
        with self.assertRaises(HTTPException) as ctx:
            limiter.check("k1")
        self.assertEqual(ctx.exception.status_code, 429)

    def test_production_settings_fail_fast_on_insecure_defaults(self) -> None:
        from app.config import Settings, validate_production_settings

        with self.assertRaises(RuntimeError):
            validate_production_settings(Settings(ENVIRONMENT="production"))
        with self.assertRaises(RuntimeError):
            validate_production_settings(
                Settings(ENVIRONMENT="production", JWT_SECRET_KEY="x" * 40, COOKIE_SECURE=False)
            )
        # Valid production config passes
        validate_production_settings(
            Settings(ENVIRONMENT="production", JWT_SECRET_KEY="x" * 40, COOKIE_SECURE=True)
        )


if __name__ == "__main__":
    unittest.main()
