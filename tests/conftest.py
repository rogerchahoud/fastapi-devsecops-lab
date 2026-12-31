"""Shared pytest fixtures for isolated temporary SQLite databases."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import config
from app.database import init_db
from app.main import app


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """Yield a FastAPI TestClient backed by a fresh temporary SQLite database."""
    db_file = tmp_path / "test_secdesk.db"
    monkeypatch.setattr(config, "DB_PATH", str(db_file))
    init_db()
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def alice_headers(client: TestClient) -> dict[str, str]:
    """Authenticate as synthetic user alice and return Authorization headers."""
    response = client.post(
        "/auth/login",
        json={"username": "alice", "password": "alice-lab-demo-2027!"},
    )
    assert response.status_code == 200
    token = response.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
