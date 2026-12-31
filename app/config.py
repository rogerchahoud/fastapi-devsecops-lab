"""Runtime configuration for SecDesk API (hardened defaults)."""

from __future__ import annotations

import os
import secrets

DB_PATH: str = os.getenv("SECDESK_DB_PATH", "secdesk.db")

# Never hardcode signing secrets in source code. In production, inject via a secret manager.
# When unset locally, generate an ephemeral cryptographically strong key per process.
JWT_SECRET_KEY: str = os.getenv("JWT_SECRET_KEY") or secrets.token_urlsafe(32)
JWT_ALGORITHM: str = "HS256"
JWT_EXPIRE_MINUTES: int = 60

# Strict outbound allowlist for webhook previews (SSRF defense-in-depth).
ALLOWED_WEBHOOK_HOSTS: frozenset[str] = frozenset(
    {
        "example.com",
        "hooks.secdesk.example",
    }
)
