"""
Root conftest — sets critical env vars before any test module is imported.
This runs before pytest collection, so all Settings singletons see the right values.
"""
import os

# Must be set before core.config.settings is instantiated
os.environ.setdefault("ANTHROPIC_API_KEY", "dummy")
os.environ.setdefault("SECRET_KEY", "test_secret_key_32_chars_minimum!")
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
os.environ.setdefault("CHROMA_PERSIST_DIR", "./rag/chroma_db")
