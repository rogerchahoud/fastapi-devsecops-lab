"""Runtime configuration for SecDesk API (INTENTIONALLY VULNERABLE DEMO BRANCH)."""

from __future__ import annotations

import os

DB_PATH: str = os.getenv("SECDESK_DB_PATH", "secdesk.db")

# INTENTIONALLY VULNERABLE — DevSecOps Lab demo only (CWE-798 hardcoded weak secrets)
JWT_SECRET_KEY: str = "dev-secret-123"
SECDESK_API_KEY: str = "secdesk_live_a1b2c3d4e5f6g7h8i9j0k1l2"
JWT_ALGORITHM: str = "HS256"
JWT_EXPIRE_MINUTES: int = 60

ALLOWED_WEBHOOK_HOSTS: frozenset[str] = frozenset(
    {
        "example.com",
        "hooks.secdesk.example",
    }
)
