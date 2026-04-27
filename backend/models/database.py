from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, Enum as SAEnum
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase
from datetime import datetime, timezone

from core.config import settings


engine = create_async_engine(settings.DATABASE_URL, echo=settings.DEBUG)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    full_name = Column(String, nullable=True)
    is_active = Column(Boolean, default=True)
    plan = Column(String, default="free")
    scans_today = Column(Integer, default=0)
    scans_reset_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class ScanResult(Base):
    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(String, unique=True, index=True, nullable=False)
    user_id = Column(Integer, nullable=True)  # nullable for anonymous scans
    content_preview = Column(String(200), nullable=False)
    input_type = Column(String, nullable=False)
    threat_level = Column(String, nullable=False)
    confidence_score = Column(Integer, nullable=False)
    report_json = Column(Text, nullable=False)  # full ScanReport stored as JSON
    scan_timestamp = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class ScanFeedback(Base):
    """
    Human-in-the-loop feedback on scan results.
    Feeds back into PreScreener retraining and eval metrics.
    """
    __tablename__ = "scan_feedback"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(String, index=True, nullable=False)       # FK → scan_results.scan_id
    user_id = Column(Integer, nullable=True)                   # nullable — anonymous allowed
    is_correct = Column(Boolean, nullable=False)               # True = AI was right
    correct_label = Column(String, nullable=True)              # override label if wrong
    comment = Column(String(500), nullable=True)               # optional free text
    ai_threat_level = Column(String, nullable=True)            # what AI said
    input_type = Column(String, nullable=True)
    content_preview = Column(String(200), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


async def get_db():
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


async def init_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
