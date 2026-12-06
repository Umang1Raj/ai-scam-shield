from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.security.auth import (
    create_access_token,
    decode_access_token,
    extract_token,
    get_current_user,
    hash_password,
    revoke_token,
    verify_password,
)
from app.core.security.rate_limit import SlidingWindowRateLimiter, client_ip_key
from app.db.models import User
from app.db.session import get_db

router = APIRouter(prefix="/auth", tags=["auth"])

_auth_limiter = SlidingWindowRateLimiter(
    max_requests=get_settings().RATE_LIMIT_AUTH_PER_MIN,
    window_seconds=60,
)


class AuthCredentials(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=8, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if "@" not in cleaned or "." not in cleaned.split("@", 1)[-1]:
            raise ValueError("Invalid email address.")
        return cleaned


class UserOut(BaseModel):
    id: int
    email: str


def _set_auth_cookie(response: Response, token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        key="access_token",
        value=token,
        httponly=True,
        samesite=settings.COOKIE_SAMESITE,
        secure=settings.COOKIE_SECURE,
        max_age=settings.JWT_EXPIRE_MINUTES * 60,
        path="/",
    )


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def register(
    payload: AuthCredentials,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> UserOut:
    _auth_limiter.check(client_ip_key(request, "auth_register"))
    existing = await db.execute(select(User).where(User.email == payload.email))
    if existing.scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    user = User(email=payload.email, password_hash=hash_password(payload.password))
    db.add(user)
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        ) from exc
    await db.refresh(user)

    token, _ = create_access_token(user.id, user.email)
    _set_auth_cookie(response, token)
    return UserOut(id=user.id, email=user.email)


@router.post("/login", response_model=UserOut)
async def login(
    payload: AuthCredentials,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> UserOut:
    _auth_limiter.check(client_ip_key(request, "auth_login"))
    res = await db.execute(select(User).where(User.email == payload.email))
    user = res.scalar_one_or_none()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    token, _ = create_access_token(user.id, user.email)
    _set_auth_cookie(response, token)
    return UserOut(id=user.id, email=user.email)


@router.post("/logout")
async def logout(
    response: Response,
    token: str = Depends(extract_token),
) -> dict:
    payload = decode_access_token(token)
    revoke_token(str(payload.get("jti", "")))
    settings = get_settings()
    response.delete_cookie(
        key="access_token",
        path="/",
        httponly=True,
        samesite=settings.COOKIE_SAMESITE,
        secure=settings.COOKIE_SECURE,
    )
    return {"status": "logged_out"}


@router.get("/me", response_model=UserOut)
async def me(current_user: User = Depends(get_current_user)) -> UserOut:
    return UserOut(id=current_user.id, email=current_user.email)
