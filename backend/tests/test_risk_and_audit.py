import asyncio
import unittest
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock

from app.core.ai.base import AIAnalysisOutput
from app.core.risk.engine import RiskAssessmentEngine
from app.core.scam_engine.schemas import HeuristicFinding, RedactionSummary
from app.core.security.audit_logger import SecurityAuditLogger
from app.db.models import SecurityAuditLog


class TestRiskAssessmentEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = RiskAssessmentEngine()

    def test_verdict_thresholds_and_floor(self) -> None:
        safe_ai = AIAnalysisOutput(
            verdict="safe",
            risk_score=10,
            summary="Clean",
            evidence=[],
            recommended_actions=[],
        )
        res_safe = self.engine.assess(safe_ai, [], RedactionSummary(), "gemini")
        self.assertEqual(res_safe.verdict, "safe")
        self.assertEqual(res_safe.risk_score, 10)

        high_finding = HeuristicFinding(
            code="SSRF_INTERNAL_IP", severity="high", description="Internal IP"
        )
        res_suspicious = self.engine.assess(
            safe_ai, [high_finding], RedactionSummary(), "gemini"
        )
        self.assertEqual(res_suspicious.verdict, "suspicious")
        self.assertGreaterEqual(res_suspicious.risk_score, 45)
        self.assertTrue(len(res_suspicious.recommended_actions) >= 1)

    def test_clean_message_with_no_findings_stays_safe(self) -> None:
        clean_ai = AIAnalysisOutput(
            verdict="safe",
            risk_score=15,
            summary="Benign message.",
            evidence=[],
            recommended_actions=[],
        )
        res = self.engine.assess(clean_ai, [], RedactionSummary(), "gemini")
        self.assertEqual(res.verdict, "safe")
        self.assertEqual(res.risk_score, 15)

    def test_exact_verdict_thresholds(self) -> None:
        self.assertEqual(self.engine.score_to_verdict(34), "safe")
        self.assertEqual(self.engine.score_to_verdict(35), "suspicious")
        self.assertEqual(self.engine.score_to_verdict(69), "suspicious")
        self.assertEqual(self.engine.score_to_verdict(70), "scam")

    def test_score_bounds_and_severity_combinations(self) -> None:
        low_f = HeuristicFinding(code="LOW_1", severity="low", description="Low")
        med_f = HeuristicFinding(code="MED_1", severity="medium", description="Med")
        high_1 = HeuristicFinding(code="HIGH_1", severity="high", description="High 1")
        high_2 = HeuristicFinding(code="HIGH_2", severity="high", description="High 2")

        # Never falls below 0
        self.assertEqual(self.engine.compute_score(0, []), 0)
        # Never exceeds 100
        self.assertEqual(self.engine.compute_score(100, [high_1, high_2]), 100)
        # Multiple high-severity findings enforce floor=75
        self.assertEqual(self.engine.compute_score(0, [high_1, high_2]), 75)
        self.assertEqual(self.engine.score_to_verdict(75), "scam")
        # Low-only (boost=3 -> +1)
        self.assertEqual(self.engine.compute_score(10, [low_f]), 11)
        # Medium-only (boost=7 -> +3)
        self.assertEqual(self.engine.compute_score(10, [med_f]), 13)
        # Mixed low + medium (boost=10 -> +5)
        self.assertEqual(self.engine.compute_score(10, [low_f, med_f]), 15)


class TestPersistedAuditChain(unittest.IsolatedAsyncioTestCase):
    async def test_sequential_events_in_one_transaction_and_legacy_rows(self) -> None:
        logger = SecurityAuditLogger()
        legacy_row = SecurityAuditLog(
            event_type="LEGACY_EVENT",
            severity="low",
            action_taken="ALLOWED",
            details="Legacy record",
            prev_hash=None,
            event_hash=None,
            created_at=datetime.now(timezone.utc),
        )

        stored_hashes: list[str] = []
        mock_db = MagicMock()
        mock_db.flush = AsyncMock()

        def _add(row: SecurityAuditLog) -> None:
            if row.event_hash:
                stored_hashes.append(row.event_hash)

        mock_db.add = MagicMock(side_effect=_add)

        async def _execute(stmt, params=None):
            res = MagicMock()
            res.scalar_one_or_none.return_value = stored_hashes[-1] if stored_hashes else None
            return res

        mock_db.execute = AsyncMock(side_effect=_execute)

        row1 = await logger.persist_event(
            mock_db, "SECRET_REDACTED", "medium", "REDACTED", "Redacted 1 token"
        )
        row2 = await logger.persist_event(
            mock_db, "ANALYSIS_COMPLETED", "low", "ALLOWED", "verdict=safe score=10"
        )

        self.assertEqual(row2.prev_hash, row1.event_hash)
        self.assertEqual(mock_db.flush.await_count, 2)
        self.assertTrue(SecurityAuditLogger.verify_persisted_chain([legacy_row, row1, row2]))

        # NULL-hash row inserted after chain begins must fail verification
        injected_null = SecurityAuditLog(
            event_type="INJECTED",
            severity="low",
            action_taken="ALLOWED",
            details="Injected",
            prev_hash=None,
            event_hash=None,
            created_at=datetime.now(timezone.utc),
        )
        self.assertFalse(
            SecurityAuditLogger.verify_persisted_chain([legacy_row, row1, injected_null, row2])
        )

        # Tampered event hash must fail verification
        row1.details = "Tampered details"
        self.assertFalse(SecurityAuditLogger.verify_persisted_chain([legacy_row, row1, row2]))

    async def test_concurrent_audit_writes_acquire_advisory_lock(self) -> None:
        logger = SecurityAuditLogger()
        lock_calls = 0

        def _make_db():
            db = MagicMock()
            db.add = MagicMock()
            db.flush = AsyncMock()

            async def _execute(stmt, params=None):
                nonlocal lock_calls
                if params and params.get("key") == SecurityAuditLogger.AUDIT_LOCK_KEY:
                    lock_calls += 1
                res = MagicMock()
                res.scalar_one_or_none.return_value = None
                return res

            db.execute = AsyncMock(side_effect=_execute)
            return db

        await asyncio.gather(
            logger.persist_event(_make_db(), "E1", "low", "ALLOWED", "d1"),
            logger.persist_event(_make_db(), "E2", "low", "ALLOWED", "d2"),
        )
        self.assertEqual(lock_calls, 2)

    async def test_modified_hash_and_deleted_middle_record_detected(self) -> None:
        logger = SecurityAuditLogger()
        stored_hashes: list[str] = []
        mock_db = MagicMock()
        mock_db.flush = AsyncMock()
        mock_db.add = MagicMock(side_effect=lambda r: stored_hashes.append(r.event_hash) if r.event_hash else None)

        async def _execute(stmt, params=None):
            res = MagicMock()
            res.scalar_one_or_none.return_value = stored_hashes[-1] if stored_hashes else None
            return res

        mock_db.execute = AsyncMock(side_effect=_execute)

        r1 = await logger.persist_event(mock_db, "E1", "low", "ALLOWED", "d1")
        r2 = await logger.persist_event(mock_db, "E2", "low", "ALLOWED", "d2")
        r3 = await logger.persist_event(mock_db, "E3", "low", "ALLOWED", "d3")

        self.assertTrue(SecurityAuditLogger.verify_persisted_chain([]))
        self.assertTrue(SecurityAuditLogger.verify_persisted_chain([r1, r2, r3]))
        # Deleted middle record breaks chain
        self.assertFalse(SecurityAuditLogger.verify_persisted_chain([r1, r3]))
        # Modified event_hash breaks chain
        r2.event_hash = "0" * 64
        self.assertFalse(SecurityAuditLogger.verify_persisted_chain([r1, r2, r3]))


if __name__ == "__main__":
    unittest.main()
