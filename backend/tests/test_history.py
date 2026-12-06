import unittest
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock

from fastapi import HTTPException
from pydantic import ValidationError

from app.api.v1.history import ScanHistoryResponse, get_scan_history
from app.db.models import ScanRecord, User


class TestScanHistory(unittest.IsolatedAsyncioTestCase):
    async def test_returns_paginated_history_newest_first(self) -> None:
        now = datetime.now(timezone.utc)
        rows = [
            ScanRecord(
                id=2,
                input_type="url",
                verdict="scam",
                risk_score=90,
                provider_used="gemini",
                summary="Phishing URL",
                evidence={"items": []},
                created_at=now,
            ),
            ScanRecord(
                id=1,
                input_type="sms",
                verdict="safe",
                risk_score=10,
                provider_used="gemini",
                summary="Normal message",
                evidence={"items": []},
                created_at=now,
            ),
        ]

        count_res = MagicMock()
        count_res.scalar_one.return_value = 2

        rows_res = MagicMock()
        rows_res.scalars.return_value.all.return_value = rows

        mock_db = MagicMock()
        mock_db.execute = AsyncMock(side_effect=[count_res, rows_res])

        res = await get_scan_history(
            limit=20,
            offset=0,
            current_user=User(id=1, email="u@example.com"),
            db=mock_db,
        )
        self.assertIsInstance(res, ScanHistoryResponse)
        self.assertEqual(res.total, 2)
        self.assertEqual(res.limit, 20)
        self.assertEqual(res.offset, 0)
        self.assertEqual([item.id for item in res.items], [2, 1])

    def test_invalid_limit_or_offset_rejected_by_fastapi_query(self) -> None:
        import inspect

        sig = inspect.signature(get_scan_history)
        limit_meta = sig.parameters["limit"].default.metadata
        offset_meta = sig.parameters["offset"].default.metadata

        self.assertTrue(any(getattr(m, "ge", None) == 1 for m in limit_meta))
        self.assertTrue(any(getattr(m, "le", None) == 100 for m in limit_meta))
        self.assertTrue(any(getattr(m, "ge", None) == 0 for m in offset_meta))


if __name__ == "__main__":
    unittest.main()
