from datetime import datetime
from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security.audit_logger import SecurityAuditLogger
from app.core.security.auth import get_current_user
from app.db.models import SecurityAuditLog, User
from app.db.session import get_db

router = APIRouter(tags=["audit"])


class SecurityAuditItem(BaseModel):
    id: int
    event_type: str
    severity: str
    action_taken: str
    details: str
    created_at: datetime
    hash_chained: bool


class SecurityAuditResponse(BaseModel):
    items: list[SecurityAuditItem]
    total: int
    limit: int
    offset: int
    chain_valid: bool


@router.get("/audit", response_model=SecurityAuditResponse)
async def get_security_audit_logs(
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> SecurityAuditResponse:
    """Return paginated sanitized audit events for the authenticated user and chain status."""
    all_stmt = select(SecurityAuditLog).order_by(SecurityAuditLog.id.asc())
    all_rows = list((await db.execute(all_stmt)).scalars().all())
    chain_valid = SecurityAuditLogger.verify_persisted_chain(all_rows)
    user_rows = [r for r in all_rows if r.user_id == current_user.id]
    total = len(user_rows)

    paged_stmt = (
        select(SecurityAuditLog)
        .where(SecurityAuditLog.user_id == current_user.id)
        .order_by(SecurityAuditLog.created_at.desc(), SecurityAuditLog.id.desc())
        .offset(offset)
        .limit(limit)
    )
    paged_rows = (await db.execute(paged_stmt)).scalars().all()

    items = [
        SecurityAuditItem(
            id=row.id,
            event_type=row.event_type,
            severity=row.severity,
            action_taken=row.action_taken,
            details=row.details,
            created_at=row.created_at,
            hash_chained=row.event_hash is not None,
        )
        for row in paged_rows
    ]
    return SecurityAuditResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        chain_valid=chain_valid,
    )
