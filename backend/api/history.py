from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, delete, func

from models.database import get_db, ScanResult, User
from models.schemas import ScanHistoryItem, ScanReport, InputType, ThreatLevel
from core.dependencies import get_current_user
from datetime import datetime, timezone

router = APIRouter(prefix="/api/history", tags=["History"])


@router.get("/", summary="Get paginated scan history for the current user")
async def get_history(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    offset = (page - 1) * page_size

    # Total count
    count_result = await db.execute(
        select(func.count()).where(ScanResult.user_id == current_user.id)
    )
    total = count_result.scalar_one()

    # Page of results
    result = await db.execute(
        select(ScanResult)
        .where(ScanResult.user_id == current_user.id)
        .order_by(ScanResult.scan_timestamp.desc())
        .offset(offset)
        .limit(page_size)
    )
    rows = result.scalars().all()

    items = [
        ScanHistoryItem(
            scan_id=r.scan_id,
            content_preview=r.content_preview,
            input_type=InputType(r.input_type),
            threat_level=ThreatLevel(r.threat_level),
            confidence_score=r.confidence_score,
            scan_timestamp=r.scan_timestamp
            if r.scan_timestamp.tzinfo
            else r.scan_timestamp.replace(tzinfo=timezone.utc),
        )
        for r in rows
    ]

    return {
        "scans": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": (total + page_size - 1) // page_size,
        "scans_today": current_user.scans_today,
        "daily_limit": 20 if current_user.plan == "free" else 10000,
    }


@router.delete("/{scan_id}", status_code=204, summary="Delete a scan from history")
async def delete_scan(
    scan_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(
        select(ScanResult).where(
            ScanResult.scan_id == scan_id,
            ScanResult.user_id == current_user.id,
        )
    )
    row = result.scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    await db.delete(row)
