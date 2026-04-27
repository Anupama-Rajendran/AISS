import asyncio
import logging
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager

from core.config import settings
from models.database import init_db
from api.health import router as health_router
from api.scan import router as scan_router
from api.rag import router as rag_router
from api.auth import router as auth_router
from api.history import router as history_router
from api.feedback import router as feedback_router

logger = logging.getLogger(__name__)


def _warmup():
    """
    Pre-load heavy models in a background thread at startup so the first
    user scan isn't slow.
      - sentence-transformers all-MiniLM-L6-v2 (~80 MB, downloads once)
      - PreScreener joblib model
    Note: ChromaDB is intentionally NOT initialised here to avoid a race
    condition with docker compose exec ingest commands on startup.
    """
    try:
        from rag.chroma_client import get_embedding_function
        ef = get_embedding_function()
        ef(["warmup"])   # triggers model download + load
        logger.info("Warmup: sentence-transformers model loaded ✓")
    except Exception as e:
        logger.warning(f"Warmup: embedding model load skipped — {e}")

    try:
        from prescreener.prescreener import PreScreener
        ps = PreScreener()
        if ps._ready:
            ps.predict("warmup text", "sms")
            logger.info("Warmup: PreScreener model loaded ✓")
    except Exception as e:
        logger.warning(f"Warmup: PreScreener load skipped — {e}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: initialize database tables
    await init_db()
    # Warm up ML models in background — don't block startup
    loop = asyncio.get_event_loop()
    loop.run_in_executor(None, _warmup)
    logger.info("Background warmup started — first scan will be fast once complete")
    yield
    # Shutdown: nothing to clean up yet


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description=(
        "AI Scam Shield — a multi-agent, RAG-powered scam detection API. "
        "Submit a URL, email body, or SMS text and receive a structured threat report "
        "with confidence score, red flags, and plain-English explanation."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173"],  # React dev servers
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health_router)
app.include_router(auth_router)
app.include_router(scan_router)
app.include_router(rag_router)
app.include_router(history_router)
app.include_router(feedback_router)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=settings.DEBUG)
