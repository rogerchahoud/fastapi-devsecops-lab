"""Functional API regression tests."""

from __future__ import annotations

import socket
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.security import validate_webhook_url


def test_health_endpoint(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("X-Frame-Options") == "DENY"


def test_login_valid_and_invalid(client: TestClient) -> None:
    ok_resp = client.post(
        "/auth/login",
        json={"username": "alice", "password": "alice-lab-demo-2027!"},
    )
    assert ok_resp.status_code == 200
    body = ok_resp.json()
    assert body["token_type"] == "bearer"
    assert isinstance(body["access_token"], str) and len(body["access_token"]) > 20

    bad_resp = client.post(
        "/auth/login",
        json={"username": "alice", "password": "wrong-password"},
    )
    assert bad_resp.status_code == 401


def test_alice_can_read_own_ticket(
    client: TestClient,
    alice_headers: dict[str, str],
) -> None:
    response = client.get("/tickets/1", headers=alice_headers)
    assert response.status_code == 200
    data = response.json()
    assert data["owner_username"] == "alice"
    assert data["title"] == "VPN access request"


def test_alice_can_search_own_tickets(
    client: TestClient,
    alice_headers: dict[str, str],
) -> None:
    response = client.get("/tickets/search", params={"q": "VPN"}, headers=alice_headers)
    assert response.status_code == 200
    items = response.json()["items"]
    assert len(items) == 1
    assert items[0]["owner_username"] == "alice"


def test_validate_webhook_url_allows_public_allowlisted_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_getaddrinfo(*_args: Any, **_kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    validated = validate_webhook_url("https://example.com/hook")
    assert validated == "https://example.com/hook"
