"""
Integration tests for /api/auth/* and /api/history/* endpoints.
Uses an in-memory SQLite database — no Postgres or API key required.
Env vars are set in conftest.py (root backend dir) before any module is imported.
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
import pytest_asyncio
import json
from datetime import datetime, timezone

from httpx import AsyncClient, ASGITransport
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker

from models.database import Base, get_db, User, ScanResult
from core.security import hash_password, create_access_token
from main import app

# ── In-memory SQLite test engine ──────────────────────────────────────────────

TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"
test_engine = create_async_engine(TEST_DATABASE_URL, echo=False)
TestSession = async_sessionmaker(test_engine, expire_on_commit=False)


async def override_get_db():
    async with TestSession() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


app.dependency_overrides[get_db] = override_get_db


@pytest_asyncio.fixture(autouse=True)
async def setup_db():
    """Create tables before each test, drop after."""
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


@pytest_asyncio.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest_asyncio.fixture
async def db_session():
    async with TestSession() as session:
        yield session


# ── Helper ────────────────────────────────────────────────────────────────────

async def create_user(db, email="alice@example.com", password="password123"):
    user = User(email=email, hashed_password=hash_password(password), full_name="Alice")
    db.add(user)
    await db.flush()
    await db.refresh(user)
    return user


def auth_headers(user_email: str) -> dict:
    token = create_access_token(user_email)
    return {"Authorization": f"Bearer {token}"}


# ── Register tests ────────────────────────────────────────────────────────────

class TestRegister:
    @pytest.mark.asyncio
    async def test_register_success(self, client):
        resp = await client.post("/api/auth/register", json={
            "email": "newuser@example.com",
            "password": "strongpass1",
        })
        assert resp.status_code == 201
        data = resp.json()
        assert data["email"] == "newuser@example.com"
        assert "id" in data
        assert data["scans_today"] == 0
        assert data["plan"] == "free"

    @pytest.mark.asyncio
    async def test_register_with_full_name(self, client):
        resp = await client.post("/api/auth/register", json={
            "email": "bob@example.com",
            "password": "password99",
            "full_name": "Bob Builder",
        })
        assert resp.status_code == 201
        assert resp.json()["full_name"] == "Bob Builder"

    @pytest.mark.asyncio
    async def test_register_duplicate_email(self, client):
        payload = {"email": "dup@example.com", "password": "password123"}
        await client.post("/api/auth/register", json=payload)
        resp = await client.post("/api/auth/register", json=payload)
        assert resp.status_code == 400
        assert "already registered" in resp.json()["detail"]

    @pytest.mark.asyncio
    async def test_register_missing_email(self, client):
        resp = await client.post("/api/auth/register", json={"password": "pass1234"})
        assert resp.status_code == 422

    @pytest.mark.asyncio
    async def test_register_missing_password(self, client):
        resp = await client.post("/api/auth/register", json={"email": "a@b.com"})
        assert resp.status_code == 422


# ── Login tests ───────────────────────────────────────────────────────────────

class TestLogin:
    @pytest.mark.asyncio
    async def test_login_success(self, client, db_session):
        await create_user(db_session)
        await db_session.commit()
        resp = await client.post("/api/auth/login", json={
            "email": "alice@example.com",
            "password": "password123",
        })
        assert resp.status_code == 200
        data = resp.json()
        assert "access_token" in data
        assert data["token_type"] == "bearer"

    @pytest.mark.asyncio
    async def test_login_wrong_password(self, client, db_session):
        await create_user(db_session)
        await db_session.commit()
        resp = await client.post("/api/auth/login", json={
            "email": "alice@example.com",
            "password": "wrongpass",
        })
        assert resp.status_code == 401

    @pytest.mark.asyncio
    async def test_login_nonexistent_user(self, client):
        resp = await client.post("/api/auth/login", json={
            "email": "nobody@example.com",
            "password": "password123",
        })
        assert resp.status_code == 401

    @pytest.mark.asyncio
    async def test_login_token_is_decodable(self, client, db_session):
        await create_user(db_session)
        await db_session.commit()
        resp = await client.post("/api/auth/login", json={
            "email": "alice@example.com",
            "password": "password123",
        })
        token = resp.json()["access_token"]
        from core.security import decode_token
        assert decode_token(token) == "alice@example.com"


# ── /me tests ─────────────────────────────────────────────────────────────────

class TestMe:
    @pytest.mark.asyncio
    async def test_me_authenticated(self, client, db_session):
        user = await create_user(db_session)
        await db_session.commit()
        resp = await client.get("/api/auth/me", headers=auth_headers(user.email))
        assert resp.status_code == 200
        assert resp.json()["email"] == "alice@example.com"

    @pytest.mark.asyncio
    async def test_me_unauthenticated(self, client):
        resp = await client.get("/api/auth/me")
        assert resp.status_code == 401

    @pytest.mark.asyncio
    async def test_me_invalid_token(self, client):
        resp = await client.get("/api/auth/me",
                                headers={"Authorization": "Bearer garbage.token.here"})
        assert resp.status_code == 401


# ── History tests ─────────────────────────────────────────────────────────────

def _make_scan(user_id, scan_id="scan-001", threat="SAFE"):
    return ScanResult(
        scan_id=scan_id,
        user_id=user_id,
        content_preview="http://example.com",
        input_type="url",
        threat_level=threat,
        confidence_score=10,
        report_json=json.dumps({"scan_id": scan_id, "threat_level": threat}),
        scan_timestamp=datetime.now(timezone.utc),
    )


class TestHistory:
    @pytest.mark.asyncio
    async def test_history_empty(self, client, db_session):
        user = await create_user(db_session)
        await db_session.commit()
        resp = await client.get("/api/history/", headers=auth_headers(user.email))
        assert resp.status_code == 200
        data = resp.json()
        assert data["scans"] == []
        assert data["total"] == 0

    @pytest.mark.asyncio
    async def test_history_returns_own_scans(self, client, db_session):
        user = await create_user(db_session)
        db_session.add(_make_scan(user.id, "scan-001", "HIGH"))
        db_session.add(_make_scan(user.id, "scan-002", "SAFE"))
        await db_session.commit()
        resp = await client.get("/api/history/", headers=auth_headers(user.email))
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 2
        assert len(data["scans"]) == 2

    @pytest.mark.asyncio
    async def test_history_does_not_leak_other_users(self, client, db_session):
        user_a = await create_user(db_session, "a@example.com")
        user_b = await create_user(db_session, "b@example.com")
        db_session.add(_make_scan(user_b.id, "scan-b01"))
        await db_session.commit()
        resp = await client.get("/api/history/", headers=auth_headers(user_a.email))
        assert resp.json()["total"] == 0

    @pytest.mark.asyncio
    async def test_history_pagination(self, client, db_session):
        user = await create_user(db_session)
        for i in range(5):
            db_session.add(_make_scan(user.id, f"scan-{i:03d}"))
        await db_session.commit()
        resp = await client.get("/api/history/",
                                params={"page": 1, "page_size": 3},
                                headers=auth_headers(user.email))
        data = resp.json()
        assert data["total"] == 5
        assert len(data["scans"]) == 3
        assert data["pages"] == 2

    @pytest.mark.asyncio
    async def test_history_unauthenticated(self, client):
        resp = await client.get("/api/history/")
        assert resp.status_code == 401

    @pytest.mark.asyncio
    async def test_delete_scan(self, client, db_session):
        user = await create_user(db_session)
        db_session.add(_make_scan(user.id, "scan-del"))
        await db_session.commit()
        resp = await client.delete("/api/history/scan-del", headers=auth_headers(user.email))
        assert resp.status_code == 204
        # Verify gone
        resp2 = await client.get("/api/history/", headers=auth_headers(user.email))
        assert resp2.json()["total"] == 0

    @pytest.mark.asyncio
    async def test_delete_scan_not_found(self, client, db_session):
        user = await create_user(db_session)
        await db_session.commit()
        resp = await client.delete("/api/history/nonexistent", headers=auth_headers(user.email))
        assert resp.status_code == 404

    @pytest.mark.asyncio
    async def test_delete_scan_other_user_forbidden(self, client, db_session):
        user_a = await create_user(db_session, "a@example.com")
        user_b = await create_user(db_session, "b@example.com")
        db_session.add(_make_scan(user_b.id, "scan-b"))
        await db_session.commit()
        resp = await client.delete("/api/history/scan-b", headers=auth_headers(user_a.email))
        assert resp.status_code == 404

    @pytest.mark.asyncio
    async def test_history_scans_today_counter(self, client, db_session):
        user = await create_user(db_session)
        user.scans_today = 7
        await db_session.commit()
        resp = await client.get("/api/history/", headers=auth_headers(user.email))
        assert resp.json()["scans_today"] == 7
