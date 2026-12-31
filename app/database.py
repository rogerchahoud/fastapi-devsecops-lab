"""SQLite storage, scrypt password hashing, and synthetic demo seed data."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import sqlite3
from contextlib import contextmanager
from typing import Iterator

from app import config

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32


def hash_password(plain_text: str, salt: bytes | None = None) -> tuple[str, str]:
    """Derive a salted scrypt digest encoded in Base64."""
    actual_salt = salt if salt is not None else os.urandom(16)
    digest = hashlib.scrypt(
        plain_text.encode("utf-8"),
        salt=actual_salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return (
        base64.b64encode(actual_salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


def verify_password(plain_text: str, salt_b64: str, expected_hash_b64: str) -> bool:
    """Verify a plaintext credential using constant-time digest comparison."""
    salt = base64.b64decode(salt_b64.encode("ascii"))
    _, computed_hash_b64 = hash_password(plain_text, salt=salt)
    return hmac.compare_digest(computed_hash_b64, expected_hash_b64)


@contextmanager
def get_connection() -> Iterator[sqlite3.Connection]:
    """Yield a SQLite connection configured with row dict access."""
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def _demo_passphrase(label: str) -> str:
    """Return synthetic passphrase for local educational seed accounts only."""
    env_key = f"SECDESK_DEMO_{label.upper()}"
    return os.getenv(env_key, f"{label}-lab-demo-2027!")


def init_db() -> None:
    """Create tables and idempotently seed synthetic demo users and tickets."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS tickets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_username TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                is_private INTEGER NOT NULL DEFAULT 0
            )
            """
        )

        # Synthetic local demo accounts (override via SECDESK_DEMO_* env vars).
        seed_users = [
            ("alice", _demo_passphrase("alice"), "user"),
            ("bob", _demo_passphrase("bob"), "user"),
            ("admin", _demo_passphrase("admin"), "admin"),
        ]
        for username, plain_value, role in seed_users:
            existing = cursor.execute(
                "SELECT id FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            if existing is None:
                salt_b64, digest_b64 = hash_password(plain_value)
                cursor.execute(
                    """
                    INSERT INTO users (username, password_salt, password_hash, role)
                    VALUES (?, ?, ?, ?)
                    """,
                    (username, salt_b64, digest_b64, role),
                )

        ticket_count_row = cursor.execute("SELECT COUNT(*) AS cnt FROM tickets").fetchone()
        ticket_count = int(ticket_count_row["cnt"]) if ticket_count_row is not None else 0
        if ticket_count == 0:
            seed_tickets = [
                ("alice", "VPN access request", "Need VPN onboarding for Q1", 0),
                (
                    "bob",
                    "Confidential: Finance DB rotation",
                    "INTERNAL-BOB-SECRET-TICKET-9941",
                    1,
                ),
                ("alice", "Laptop keyboard replacement", "Spacebar sticking intermittently", 0),
            ]
            cursor.executemany(
                """
                INSERT INTO tickets (owner_username, title, description, is_private)
                VALUES (?, ?, ?, ?)
                """,
                seed_tickets,
            )

        conn.commit()
