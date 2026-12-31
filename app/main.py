"""SecDesk API — hardened FastAPI reference implementation."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.auth import create_access_token, get_current_user
from app.database import get_connection, init_db, verify_password
from app.security import SecurityHeadersMiddleware, validate_webhook_url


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


app = FastAPI(
    title="SecDesk API",
    description="Hardened Helpdesk & Webhook API for DevSecOps portfolio demonstration.",
    version="1.0.0",
    lifespan=lifespan,
)
app.add_middleware(SecurityHeadersMiddleware)


@app.get("/health")
def health_check() -> dict[str, str]:
    """Liveness endpoint used by CI and DAST readiness checks."""
    return {"status": "ok"}


@app.post("/auth/login")
def login(payload: LoginRequest) -> dict[str, str]:
    """Authenticate a user and issue a signed HS256 JWT."""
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
    """Search tickets using parameterized SQL scoped to the authenticated caller."""
    pattern = f"%{q}%"
    username = str(current_user["sub"])
    role = str(current_user["role"])

    with get_connection() as conn:
        if role == "admin":
            rows = conn.execute(
                """
                SELECT id, owner_username, title, description, is_private
                FROM tickets
                WHERE title LIKE ? OR description LIKE ?
                ORDER BY id
                """,
                (pattern, pattern),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, owner_username, title, description, is_private
                FROM tickets
                WHERE owner_username = ? AND (title LIKE ? OR description LIKE ?)
                ORDER BY id
                """,
                (username, pattern, pattern),
            ).fetchall()

    return {"items": [dict(row) for row in rows]}


@app.get("/tickets/{ticket_id}")
def get_ticket(
    ticket_id: int,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Fetch a single ticket while enforcing strict object-level ownership (BOLA defense)."""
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

    owner = str(row["owner_username"])
    caller = str(current_user["sub"])
    role = str(current_user["role"])
    if owner != caller and role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You are not authorized to access this ticket",
        )

    return dict(row)


@app.post("/webhooks/preview")
def preview_webhook(
    payload: WebhookPreviewRequest,
    _current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Fetch metadata from an allowlisted HTTPS webhook endpoint without following redirects."""
    try:
        safe_url = validate_webhook_url(payload.url)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    try:
        with httpx.Client(timeout=3.0, follow_redirects=False) as client:
            upstream = client.get(safe_url)
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Upstream webhook endpoint could not be reached",
        ) from exc

    return {
        "url": safe_url,
        "status_code": upstream.status_code,
        "content_length": len(upstream.content),
    }
