"""
Tamper-evident Security Audit Logger for AI Scam Shield.
Adapted from AegisVEX's TaintFirewall._record, redesigned with SHA-256
hash-chaining and strict exclusion of raw messages or credentials.
"""

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal
from sqlalchemy import desc, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import SecurityAuditLog

SeverityLevel = Literal["low", "medium", "high", "critical"]


@dataclass(frozen=True)
class AuditEvent:
    event_type: str
    severity: SeverityLevel
    action_taken: str
    details: str
    timestamp: str
    prev_hash: str
    event_hash: str


class SecurityAuditLogger:
    """Maintains an append-only, hash-chained list of sanitized security events."""

    GENESIS_HASH = "0" * 64
    AUDIT_LOCK_KEY = 8421001

    def __init__(self) -> None:
        self._events: list[AuditEvent] = []

    @staticmethod
    def _compute_hash(
        event_type: str,
        severity: str,
        action_taken: str,
        details: str,
        timestamp: str,
        prev_hash: str,
    ) -> str:
        payload = json.dumps(
            {
                "event_type": event_type,
                "severity": severity,
                "action_taken": action_taken,
                "details": details,
                "timestamp": timestamp,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def record(
        self,
        event_type: str,
        severity: SeverityLevel,
        action_taken: str,
        details: str,
    ) -> AuditEvent:
        """Record a sanitized security event (never pass raw secrets or messages)."""
        prev_hash = self._events[-1].event_hash if self._events else self.GENESIS_HASH
        timestamp = datetime.now(timezone.utc).isoformat()
        event_hash = self._compute_hash(
            event_type, severity, action_taken, details, timestamp, prev_hash
        )
        event = AuditEvent(
            event_type=event_type,
            severity=severity,
            action_taken=action_taken,
            details=details,
            timestamp=timestamp,
            prev_hash=prev_hash,
            event_hash=event_hash,
        )
        self._events.append(event)
        return event

    def verify_chain(self) -> bool:
        """Verify that no audit events have been altered or reordered."""
        expected_prev = self.GENESIS_HASH
        for ev in self._events:
            if ev.prev_hash != expected_prev:
                return False
            recomputed = self._compute_hash(
                ev.event_type,
                ev.severity,
                ev.action_taken,
                ev.details,
                ev.timestamp,
                ev.prev_hash,
            )
            if ev.event_hash != recomputed:
                return False
            expected_prev = ev.event_hash
        return True

    @property
    def events(self) -> list[AuditEvent]:
        return list(self._events)

    async def persist_event(
        self,
        db: AsyncSession,
        event_type: str,
        severity: SeverityLevel,
        action_taken: str,
        details: str,
        user_id: int | None = None,
    ) -> SecurityAuditLog:
        """Persist a hash-chained, sanitized security event to PostgreSQL."""
        await db.execute(
            text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": self.AUDIT_LOCK_KEY},
        )
        stmt = (
            select(SecurityAuditLog.event_hash)
            .where(SecurityAuditLog.event_hash.is_not(None))
            .order_by(desc(SecurityAuditLog.id))
            .limit(1)
        )
        res = await db.execute(stmt)
        prev_hash = res.scalar_one_or_none() or self.GENESIS_HASH

        created_at = datetime.now(timezone.utc)
        event_hash = self._compute_hash(
            event_type,
            severity,
            action_taken,
            details,
            created_at.isoformat(),
            prev_hash,
        )
        row = SecurityAuditLog(
            user_id=user_id,
            event_type=event_type,
            severity=severity,
            action_taken=action_taken,
            details=details,
            prev_hash=prev_hash,
            event_hash=event_hash,
            created_at=created_at,
        )
        db.add(row)
        await db.flush()
        return row

    @classmethod
    def verify_persisted_chain(cls, records: list[SecurityAuditLog]) -> bool:
        """Verify hash-chain integrity across persisted SecurityAuditLog rows."""
        expected_prev = cls.GENESIS_HASH
        chain_started = False
        for row in records:
            if row.event_hash is None:
                if chain_started:
                    return False
                continue
            chain_started = True
            if row.prev_hash != expected_prev:
                return False
            ts = (
                row.created_at.isoformat()
                if row.created_at.tzinfo is not None
                else row.created_at.replace(tzinfo=timezone.utc).isoformat()
            )
            recomputed = cls._compute_hash(
                row.event_type,
                row.severity,
                row.action_taken,
                row.details,
                ts,
                row.prev_hash,
            )
            if row.event_hash != recomputed:
                return False
            expected_prev = row.event_hash
        return True
