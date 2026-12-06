import asyncio
import unittest
from sqlalchemy import delete, select

from app.core.security.audit_logger import SecurityAuditLogger
from app.db.models import SecurityAuditLog
from app.db.session import AsyncSessionLocal


class TestLivePostgresAuditConcurrency(unittest.IsolatedAsyncioTestCase):
    """Genuine database-level concurrency tests against PostgreSQL."""

    async def test_concurrent_audit_writes_and_rollback_preserve_chain(self) -> None:
        logger = SecurityAuditLogger()
        created_ids: list[int] = []

        async def _write_event(idx: int) -> int:
            async with AsyncSessionLocal() as db:
                row = await logger.persist_event(
                    db,
                    "CONCURRENCY_TEST",
                    "low",
                    "ALLOWED",
                    f"concurrent_worker={idx}",
                )
                await db.commit()
                await db.refresh(row)
                return row.id

        try:
            # 1. Run 5 concurrent writes in separate sessions/transactions
            ids = await asyncio.gather(*[_write_event(i) for i in range(5)])
            created_ids.extend(ids)
            self.assertEqual(len(set(ids)), 5)

            # 2. Simulate a rolled-back transaction (must not break chain)
            async with AsyncSessionLocal() as db_rb:
                await logger.persist_event(
                    db_rb,
                    "CONCURRENCY_ROLLBACK_TEST",
                    "low",
                    "BLOCKED",
                    "should_rollback",
                )
                await db_rb.rollback()

            # 3. Verify complete persisted chain in PostgreSQL
            async with AsyncSessionLocal() as db_read:
                rows = list(
                    (
                        await db_read.execute(
                            select(SecurityAuditLog).order_by(SecurityAuditLog.id.asc())
                        )
                    )
                    .scalars()
                    .all()
                )
                self.assertTrue(SecurityAuditLogger.verify_persisted_chain(rows))
        finally:
            if created_ids:
                async with AsyncSessionLocal() as db_clean:
                    await db_clean.execute(
                        delete(SecurityAuditLog).where(SecurityAuditLog.id.in_(created_ids))
                    )
                    await db_clean.commit()


if __name__ == "__main__":
    unittest.main()
