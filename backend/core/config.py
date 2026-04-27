from pydantic_settings import BaseSettings, SettingsConfigDict
from functools import lru_cache


class Settings(BaseSettings):
    # App
    APP_NAME: str = "AI Scam Shield"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False

    # Anthropic
    ANTHROPIC_API_KEY: str
    CLAUDE_MODEL: str = "claude-sonnet-4-6"

    # Database
    DATABASE_URL: str = "postgresql+asyncpg://aiss:aiss@localhost:5432/aiss"

    # Redis (for caching scan results)
    REDIS_URL: str = "redis://localhost:6379"

    # JWT Auth
    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24  # 24 hours

    # ChromaDB
    CHROMA_PERSIST_DIR: str = "./rag/chroma_db"
    CHROMA_COLLECTION_PHISHING: str = "phishing_urls"
    CHROMA_COLLECTION_SPAM_SMS: str = "spam_sms"
    CHROMA_COLLECTION_SPAM_EMAIL: str = "spam_email"

    # External APIs
    PHISHTANK_API_KEY: str = ""
    URLHAUS_API_URL: str = "https://urlhaus-api.abuse.ch/v1"

    # Rate limiting
    FREE_TIER_REQUESTS_PER_DAY: int = 20
    PAID_TIER_REQUESTS_PER_DAY: int = 10000

    # Confidence thresholds
    HIGH_CONFIDENCE_THRESHOLD: int = 75
    LOW_CONFIDENCE_THRESHOLD: int = 30
    SKEPTIC_PASS_THRESHOLD: int = 40  # Lower score if RAG finds no evidence

    model_config = SettingsConfigDict(env_file=".env", case_sensitive=True)


@lru_cache()
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
