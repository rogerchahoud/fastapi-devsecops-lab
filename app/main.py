"""SecDesk API — INTENTIONALLY VULNERABLE demo branch for DevSecOps Security Gate PR."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.auth import create_access_token, get_current_user
from app.database import get_connection, init_db, verify_password


class LoginRequest(BaseModel):
    """Credentials payload for issuing a bearer JWT."""

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class WebhookPreviewRequest(BaseModel):
    """Outbound webhook URL preview request."""

    url: str = Field(min_length=8, max_length=2048)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize SQLite schema and synthetic demo data at startup."""
    init_db()
    yield


# INTENTIONALLY VULNERABLE — SecurityHeadersMiddleware removed (CWE-693)
app = FastAPI(
    title="SecDesk API (Vulnerable Demo)",
    description="Intentionally vulnerable branch for DevSecOps Security Gate demonstration.",
    version="0.9.0-vulnerable",
    lifespan=lifespan,
)


@app.get("/health")
def health_check() -> dict[str, str]:
    """Liveness endpoint used by CI and DAST readiness checks."""
    return {"status": "ok"}


@app.get("/internal/metadata")
def internal_metadata() -> dict[str, str]:
    """INTENTIONALLY VULNERABLE — simulated internal cloud metadata service for SSRF PoC."""
    return {
        "instance_id": "i-secdesk-lab-01",
        "internal_token": "internal-sim-metadata-value",
    }


@app.post("/auth/login")
def login(payload: LoginRequest) -> dict[str, str]:
    """Authenticate a user and issue a JWT."""
    with get_connection() as conn:
        user = conn.execute(
            "SELECT username, password_salt, password_hash, role FROM users WHERE username = ?",
            (payload.username,),
        ).fetchone()

    if user is None or not verify_password(
        payload.password,
        str(user["password_salt"]),
        str(user["password_hash"]),
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    token = create_access_token(username=str(user["username"]), role=str(user["role"]))
    return {"access_token": token, "token_type": "bearer"}


@app.get("/tickets/search")
def search_tickets(
    q: str = Query(default="", max_length=100),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, list[dict[str, Any]]]:
    """INTENTIONALLY VULNERABLE — DevSecOps Lab demo only (CWE-89 SQL Injection)."""
    username = str(current_user["sub"])
    # Unsafe string concatenation allows `' OR 1=1 --` to bypass tenant scoping.
    sql = (
        "SELECT id, owner_username, title, description, is_private "
        f"FROM tickets WHERE owner_username = '{username}' "
        f"AND title LIKE '%{q}%' ORDER BY id"
    )
    with get_connection() as conn:
        rows = conn.execute(sql).fetchall()

    return {"items": [dict(row) for row in rows]}


@app.get("/tickets/{ticket_id}")
def get_ticket(
    ticket_id: int,
    _current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """INTENTIONALLY VULNERABLE — DevSecOps Lab demo only (CWE-639 IDOR/BOLA)."""
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT id, owner_username, title, description, is_private
            FROM tickets
            WHERE id = ?
            """,
            (ticket_id,),
        ).fetchone()

    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ticket not found")

    # Ownership check intentionally omitted!
    return dict(row)


@app.post("/webhooks/preview")
def preview_webhook(
    payload: WebhookPreviewRequest,
    _current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """INTENTIONALLY VULNERABLE — DevSecOps Lab demo only (CWE-918 SSRF)."""
    try:
        upstream = httpx.get(payload.url, timeout=3.0, follow_redirects=True)
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Upstream webhook endpoint could not be reached",
        ) from exc

    return {
        "url": payload.url,
        "status_code": upstream.status_code,
        "content_length": len(upstream.content),
        "body_preview": upstream.text[:500],
    }
