"""
FastAPI dependency functions for auth and rate limiting.
"""
from __future__ import annotations

from datetime import datetime, timezone, timedelta

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from core.security import decode_token
from core.config import settings
from models.database import get_db, User

bearer_scheme = HTTPBearer(auto_error=False)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    """Require a valid JWT. Raises 401 if missing or invalid."""
    if credentials is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")

    email = decode_token(credentials.credentials)
    if email is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token")

    result = await db.execute(select(User).where(User.email == email))
    user = result.scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive")

    return user


async def get_optional_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> User | None:
    """Return user if valid JWT present, else None (anonymous allowed)."""
    if credentials is None:
        return None
    email = decode_token(credentials.credentials)
    if email is None:
        return None
    result = await db.execute(select(User).where(User.email == email))
    return result.scalar_one_or_none()


async def check_rate_limit(user: User) -> User:
    """
    Enforce daily scan limits per plan.
    Resets the counter if it's a new day.
    """
    now = datetime.now(timezone.utc)
    reset_at = user.scans_reset_at

    # Make reset_at timezone-aware if stored naive
    if reset_at.tzinfo is None:
        reset_at = reset_at.replace(tzinfo=timezone.utc)

    # Reset counter if a new calendar day has started
    if now.date() > reset_at.date():
        user.scans_today = 0
        user.scans_reset_at = now

    limit = (
        settings.PAID_TIER_REQUESTS_PER_DAY
        if user.plan == "paid"
        else settings.FREE_TIER_REQUESTS_PER_DAY
    )

    if user.scans_today >= limit:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Daily scan limit reached ({limit} scans/day on {user.plan} plan). Upgrade for more.",
        )

    user.scans_today += 1
    return user
