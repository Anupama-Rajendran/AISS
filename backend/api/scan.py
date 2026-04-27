from __future__ import annotations

from fastapi import APIRouter, HTTPException, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from models.schemas import ScanRequest, ScanReport
from models.database import get_db, ScanResult, User
from agents.pipeline import ScanPipeline
from core.dependencies import get_optional_user, check_rate_limit

router = APIRouter(prefix="/api/scan", tags=["Scan"])

_pipeline: ScanPipeline | None = None


def get_pipeline() -> ScanPipeline:
    global _pipeline
    if _pipeline is None:
        _pipeline = ScanPipeline()
    return _pipeline


@router.post(
    "/",
    response_model=ScanReport,
    summary="Analyze a URL, email, or SMS for scams",
)
async def scan(
    request: ScanRequest,
    db: AsyncSession = Depends(get_db),
    pipeline: ScanPipeline = Depends(get_pipeline),
    current_user: User | None = Depends(get_optional_user),
):
    # Apply rate limiting for authenticated users
    if current_user is not None:
        await check_rate_limit(current_user)

    report = await pipeline.run_async(request)

    # Persist — attribute to user if authenticated
    try:
        db.add(ScanResult(
            scan_id=report.scan_id,
            user_id=current_user.id if current_user else None,
            content_preview=request.content[:200],
            input_type=request.input_type.value,
            threat_level=report.threat_level.value,
            confidence_score=report.confidence_score,
            report_json=report.model_dump_json(),
        ))
    except Exception:
        pass

    return report


@router.get(
    "/{scan_id}",
    response_model=ScanReport,
    summary="Retrieve a previous scan by ID",
)
async def get_scan(scan_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(ScanResult).where(ScanResult.scan_id == scan_id)
    )
    row = result.scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")
    return ScanReport.model_validate_json(row.report_json)
