"""Security regression tests verifying all 4 OWASP defenses.

This test file is kept intentionally IDENTICAL on both `main` and `vulnerable`
branches so CI demonstrates failing gates on vulnerable code and green gates on `main`.
"""

from __future__ import annotations

import base64
import json
import socket
from typing import Any

import jwt
import pytest
from fastapi.testclient import TestClient

from app.security import validate_webhook_url

BOB_SECRET_MARKER = "INTERNAL-BOB-SECRET-TICKET-9941"
INTERNAL_METADATA_MARKER = "internal-sim-metadata-value"


def _forged_alg_none_token() -> str:
    header = base64.urlsafe_b64encode(
        json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":")).encode("utf-8")
    ).decode("ascii").rstrip("=")
    claims = {"sub": "bob", "role": "admin", "exp": 4102444800}
    payload = base64.urlsafe_b64encode(
        json.dumps(claims, separators=(",", ":")).encode("utf-8")
    ).decode("ascii").rstrip("=")
    return f"{header}.{payload}."


def test_sqli_blocked_on_ticket_search(
    client: TestClient,
    alice_headers: dict[str, str],
) -> None:
    response = client.get(
        "/tickets/search",
        params={"q": "' OR 1=1 --"},
        headers=alice_headers,
    )
    assert response.status_code == 200
    assert BOB_SECRET_MARKER not in response.text
    for item in response.json()["items"]:
        assert item["owner_username"] == "alice"


def test_idor_bola_blocked_on_ticket_detail(
    client: TestClient,
    alice_headers: dict[str, str],
) -> None:
    response = client.get("/tickets/2", headers=alice_headers)
    assert response.status_code == 403
    assert BOB_SECRET_MARKER not in response.text


def test_forged_jwt_alg_none_and_wrong_secret_rejected(client: TestClient) -> None:
    alg_none = _forged_alg_none_token()
    resp_none = client.get("/tickets/2", headers={"Authorization": f"Bearer {alg_none}"})
    assert resp_none.status_code == 401
    assert BOB_SECRET_MARKER not in resp_none.text

    wrong_key_token = jwt.encode(
        {"sub": "admin", "role": "admin", "exp": 4102444800},
        "completely-wrong-signing-key-value-32b",
        algorithm="HS256",
    )
    resp_wrong = client.get("/tickets/2", headers={"Authorization": f"Bearer {wrong_key_token}"})
    assert resp_wrong.status_code == 401
    assert BOB_SECRET_MARKER not in resp_wrong.text


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1:8000/internal/metadata",
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
        "https://evil.attacker.com/steal",
        "https://user:pass@example.com/hook",
    ],
)
def test_ssrf_blocks_loopback_metadata_and_non_allowlisted_hosts(
    client: TestClient,
    alice_headers: dict[str, str],
    blocked_url: str,
) -> None:
    response = client.post(
        "/webhooks/preview",
        json={"url": blocked_url},
        headers=alice_headers,
    )
    assert response.status_code == 400
    assert INTERNAL_METADATA_MARKER not in response.text


def test_ssrf_blocks_dns_rebinding_to_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(*_args: Any, **_kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(ValueError, match="disallowed IP"):
        validate_webhook_url("https://example.com/hook")
