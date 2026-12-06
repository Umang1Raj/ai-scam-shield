import unittest
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock

from app.api.v1.audit import SecurityAuditResponse, get_security_audit_logs
from app.core.security.audit_logger import SecurityAuditLogger
from app.db.models import SecurityAuditLog, User


class TestAuditEndpoint(unittest.IsolatedAsyncioTestCase):
    async def test_empty_audit_logs(self) -> None:
        empty_res = MagicMock()
        empty_res.scalars.return_value.all.return_value = []
        mock_db = MagicMock()
        mock_db.execute = AsyncMock(side_effect=[empty_res, empty_res])

        res = await get_security_audit_logs(
            limit=20, offset=0, current_user=User(id=1, email="u@example.com"), db=mock_db
        )
        self.assertIsInstance(res, SecurityAuditResponse)
        self.assertEqual(res.total, 0)
        self.assertEqual(res.items, [])
        self.assertTrue(res.chain_valid)

    async def test_valid_chain_pagination_and_no_raw_hashes_exposed(self) -> None:
        ts = datetime.now(timezone.utc)
        h1 = SecurityAuditLogger._compute_hash(
            "SECRET_REDACTED", "medium", "REDACTED", "Redacted 1 token", ts.isoformat(), SecurityAuditLogger.GENESIS_HASH
        )
        h2 = SecurityAuditLogger._compute_hash(
            "ANALYSIS_COMPLETED", "low", "ALLOWED", "verdict=safe score=10", ts.isoformat(), h1
        )
        row1 = SecurityAuditLog(
            id=1, user_id=1, event_type="SECRET_REDACTED", severity="medium", action_taken="REDACTED",
            details="Redacted 1 token", prev_hash=SecurityAuditLogger.GENESIS_HASH, event_hash=h1, created_at=ts,
        )
        row2 = SecurityAuditLog(
            id=2, user_id=1, event_type="ANALYSIS_COMPLETED", severity="low", action_taken="ALLOWED",
            details="verdict=safe score=10", prev_hash=h1, event_hash=h2, created_at=ts,
        )

        all_res = MagicMock()
        all_res.scalars.return_value.all.return_value = [row1, row2]
        paged_res = MagicMock()
        paged_res.scalars.return_value.all.return_value = [row2, row1]

        mock_db = MagicMock()
        mock_db.execute = AsyncMock(side_effect=[all_res, paged_res])

        res = await get_security_audit_logs(
            limit=20, offset=0, current_user=User(id=1, email="u@example.com"), db=mock_db
        )
        self.assertTrue(res.chain_valid)
        self.assertEqual(res.total, 2)
        self.assertEqual([i.id for i in res.items], [2, 1])
        dumped = res.model_dump()
        self.assertNotIn("prev_hash", dumped["items"][0])
        self.assertNotIn("event_hash", dumped["items"][0])
        self.assertTrue(dumped["items"][0]["hash_chained"])

    async def test_tampered_chain_returns_chain_valid_false(self) -> None:
        ts = datetime.now(timezone.utc)
        row1 = SecurityAuditLog(
            id=1, event_type="ANALYSIS_COMPLETED", severity="low", action_taken="ALLOWED",
            details="tampered", prev_hash=SecurityAuditLogger.GENESIS_HASH, event_hash="badhash", created_at=ts,
        )
        all_res = MagicMock()
        all_res.scalars.return_value.all.return_value = [row1]
        paged_res = MagicMock()
        paged_res.scalars.return_value.all.return_value = [row1]

        mock_db = MagicMock()
        mock_db.execute = AsyncMock(side_effect=[all_res, paged_res])

        res = await get_security_audit_logs(
            limit=20, offset=0, current_user=User(id=1, email="u@example.com"), db=mock_db
        )
        self.assertFalse(res.chain_valid)


if __name__ == "__main__":
    unittest.main()
