"""
Health check endpoint — reports status of all subsystems.
GET /health       → basic liveness (used by Docker healthcheck)
GET /health/full  → detailed status of DB, RAG, PreScreener, Claude config
"""
from __future__ import annotations

import time
import logging
from datetime import datetime, timezone

from fastapi import APIRouter
from sqlalchemy import text

from core.config import settings

router = APIRouter(tags=["Health"])
logger = logging.getLogger(__name__)


@router.get("/health", summary="Liveness check")
async def health():
    return {
        "status": "ok",
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/health/full", summary="Full system status — DB, RAG, PreScreener, Claude")
async def health_full():
    results: dict = {
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "overall": "ok",
        "components": {},
    }

    # ── Database ──────────────────────────────────────────────────────────────
    db_status = await _check_database()
    results["components"]["database"] = db_status

    # ── RAG / ChromaDB ────────────────────────────────────────────────────────
    rag_status = _check_rag()
    results["components"]["rag"] = rag_status

    # ── PreScreener ───────────────────────────────────────────────────────────
    prescreener_status = _check_prescreener()
    results["components"]["prescreener"] = prescreener_status

    # ── Claude API config ─────────────────────────────────────────────────────
    results["components"]["claude"] = {
        "status": "configured" if settings.ANTHROPIC_API_KEY else "missing",
        "model": settings.CLAUDE_MODEL,
        "api_key_set": bool(settings.ANTHROPIC_API_KEY),
    }

    # Overall status — degraded if any critical component is down
    critical = ["database"]
    for comp in critical:
        if results["components"].get(comp, {}).get("status") == "error":
            results["overall"] = "degraded"
            break

    return results


# ── Component checkers ────────────────────────────────────────────────────────

async def _check_database() -> dict:
    t0 = time.monotonic()
    try:
        from models.database import engine
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return {
            "status": "ok",
            "latency_ms": round((time.monotonic() - t0) * 1000, 1),
        }
    except Exception as e:
        logger.warning("DB health check failed: %s", e)
        return {"status": "error", "detail": str(e)}


def _check_rag() -> dict:
    t0 = time.monotonic()
    try:
        from rag.chroma_client import get_chroma_client
        client = get_chroma_client()
        collections = client.list_collections()
        col_names = [c.name for c in collections]
        total_docs = 0
        for c in collections:
            try:
                total_docs += c.count()
            except Exception:
                pass
        return {
            "status": "ok",
            "collections": col_names,
            "total_documents": total_docs,
            "latency_ms": round((time.monotonic() - t0) * 1000, 1),
        }
    except Exception as e:
        logger.warning("RAG health check failed: %s", e)
        return {"status": "error", "detail": str(e)}


def _check_prescreener() -> dict:
    t0 = time.monotonic()
    try:
        from prescreener.prescreener import PreScreener
        ps = PreScreener()
        if not ps.is_ready:
            return {
                "status": "not_trained",
                "detail": "Model file missing. Run: python -m prescreener.train",
            }
        # Quick inference test
        result = ps.predict("test", "sms")
        return {
            "status": "ok",
            "model_version": result.model_version,
            "latency_ms": round((time.monotonic() - t0) * 1000, 1),
        }
    except Exception as e:
        logger.warning("PreScreener health check failed: %s", e)
        return {"status": "error", "detail": str(e)}
