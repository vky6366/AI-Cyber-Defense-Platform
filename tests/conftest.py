"""Test configuration. Environment variables MUST be set before importing the app."""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_DB_FILE = Path(tempfile.gettempdir()) / "kavach_test.sqlite3"
for suffix in ("", "-wal", "-shm"):
    candidate = Path(str(_DB_FILE) + suffix)
    if candidate.exists():
        candidate.unlink()

os.environ["DATABASE_URL"] = f"sqlite:///{_DB_FILE.as_posix()}"
os.environ["JWT_SECRET"] = "unit-test-secret-key-0123456789abcdef"
os.environ["KAVACH_ENV"] = "test"
os.environ["PLATFORM_ADMIN_EMAILS"] = "admin@kavach.test"
os.environ["AUTH_RATE_LIMIT"] = "100000"
os.environ["AUTH_RATE_WINDOW"] = "1"
for key in ("LLM_API_KEY", "OPENAI_API_KEY", "ABUSEIPDB_API_KEY", "CORS_ORIGINS"):
    os.environ.pop(key, None)

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


@pytest.fixture(autouse=True)
def fresh_database():
    from app.db import Base, engine
    import app.models  # noqa: F401

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    from app.enrich import clear_cache

    clear_cache()
    yield


@pytest.fixture(scope="session")
def client():
    from app.main import app

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def signup(client):
    counter = {"n": 0}

    def _signup(org_name: str = "Acme MSSP", email: str | None = None, password: str = "StrongPass123"):
        counter["n"] += 1
        email = email or f"owner{counter['n']}@acme.test"
        res = client.post(
            "/api/v1/auth/signup",
            json={"org_name": org_name, "name": "Owner", "email": email, "password": password},
        )
        assert res.status_code == 201, res.text
        data = res.json()
        data["email"] = email
        data["password"] = password
        data["headers"] = {"Authorization": f"Bearer {data['token']}"}
        return data

    return _signup


@pytest.fixture()
def sample_files():
    attack = ROOT / "samples" / "attack"
    benign = ROOT / "samples" / "benign"
    return {"attack_dir": attack, "benign_dir": benign}
