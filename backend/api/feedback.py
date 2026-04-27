"""
Human-in-the-loop feedback API.

POST /api/feedback/           — submit feedback on a scan result
GET  /api/feedback/stats      — aggregate accuracy stats (admin)
GET  /api/feedback/queue      — borderline scans needing human review
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from models.database import get_db, ScanFeedback, ScanResult
from models.schemas import FeedbackCreate, FeedbackOut, FeedbackStats
from core.dependencies import get_current_user, get_optional_user
from models.database import User

router = APIRouter(prefix="/api/feedback", tags=["Feedback"])


@router.post("/", response_model=FeedbackOut, status_code=201,
             summary="Submit feedback on a scan result")
async def submit_feedback(
    body: FeedbackCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User | None = Depends(get_optional_user),
):
    # Verify scan exists
    scan_row = await db.execute(
        select(ScanResult).where(ScanResult.scan_id == body.scan_id)
    )
    scan = scan_row.scalar_one_or_none()
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    # Prevent duplicate feedback from same user on same scan
    if current_user:
        existing = await db.execute(
            select(ScanFeedback).where(
                ScanFeedback.scan_id == body.scan_id,
                ScanFeedback.user_id == current_user.id,
            )
        )
        if existing.scalar_one_or_none():
            raise HTTPException(status_code=409, detail="Feedback already submitted for this scan")

    feedback = ScanFeedback(
        scan_id=body.scan_id,
        user_id=current_user.id if current_user else None,
        is_correct=body.is_correct,
        correct_label=body.correct_label.value if body.correct_label else None,
        comment=body.comment,
        ai_threat_level=scan.threat_level,
        input_type=scan.input_type,
        content_preview=scan.content_preview,
        created_at=datetime.now(timezone.utc),
    )
    db.add(feedback)
    await db.flush()
    await db.refresh(feedback)
    return feedback


@router.get("/stats", response_model=FeedbackStats,
            summary="Aggregate feedback stats — accuracy, corrections breakdown")
async def feedback_stats(db: AsyncSession = Depends(get_db)):
    rows_result = await db.execute(select(ScanFeedback))
    rows = rows_result.scalars().all()

    if not rows:
        return FeedbackStats(
            total_feedback=0,
            correct_count=0,
            incorrect_count=0,
            accuracy_rate=0.0,
            most_common_correction=None,
            by_threat_level={},
        )

    correct   = [r for r in rows if r.is_correct]
    incorrect = [r for r in rows if not r.is_correct]

    corrections = [r.correct_label for r in incorrect if r.correct_label]
    most_common = Counter(corrections).most_common(1)
    most_common_label = most_common[0][0] if most_common else None

    # Breakdown: per AI threat level — how often was it right?
    by_level: dict[str, dict] = {}
    for r in rows:
        level = r.ai_threat_level or "UNKNOWN"
        if level not in by_level:
            by_level[level] = {"total": 0, "correct": 0}
        by_level[level]["total"] += 1
        if r.is_correct:
            by_level[level]["correct"] += 1
    for level, counts in by_level.items():
        counts["accuracy"] = round(counts["correct"] / counts["total"], 3) if counts["total"] else 0

    return FeedbackStats(
        total_feedback=len(rows),
        correct_count=len(correct),
        incorrect_count=len(incorrect),
        accuracy_rate=round(len(correct) / len(rows), 3),
        most_common_correction=most_common_label,
        by_threat_level=by_level,
    )


@router.get("/queue", summary="Borderline scans (40–65 confidence) needing human review")
async def review_queue(
    limit: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
):
    """
    Returns recent scans where confidence is 40–65 (MEDIUM uncertainty).
    These are the cases where human review adds the most value.
    Excludes scans that already have feedback.
    """
    # Get scan_ids that already have feedback
    fb_result = await db.execute(select(ScanFeedback.scan_id))
    reviewed_ids = {r for r in fb_result.scalars().all()}

    result = await db.execute(
        select(ScanResult)
        .where(
            ScanResult.confidence_score >= 30,
            ScanResult.confidence_score <= 65,
        )
        .order_by(ScanResult.scan_timestamp.desc())
        .limit(limit * 3)  # fetch extra, filter below
    )
    rows = result.scalars().all()

    unreviewed = [r for r in rows if r.scan_id not in reviewed_ids][:limit]

    return {
        "queue": [
            {
                "scan_id": r.scan_id,
                "content_preview": r.content_preview,
                "input_type": r.input_type,
                "ai_threat_level": r.threat_level,
                "confidence_score": r.confidence_score,
                "scan_timestamp": r.scan_timestamp,
            }
            for r in unreviewed
        ],
        "total_pending": len(unreviewed),
    }
