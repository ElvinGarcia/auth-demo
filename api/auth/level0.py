import secrets

import pyotp
from fastapi import APIRouter, Cookie, HTTPException, Response
from pydantic import BaseModel, Field

from api.auth.level2 import ensure_phone
from api.auth.level3 import ensure_mailbox_device
from api.db import db
from api.passwords import hash_password
from api.sessions import (
    clear_session_cookie,
    create_session,
    delete_session,
    get_user_by_session,
    set_session_cookie,
    session_cookie_name,
)

LEVEL = 0
router = APIRouter(prefix="/api/level0", tags=["level0"])

# Deliberately weak accounts so the attacker view has something to attack.
SEED_ACCOUNTS = [
    ("admin", "admin123"),
    ("alice", "password1"),
    ("bob", "qwerty"),
    ("carol", "letmein"),
]


def seed() -> None:
    with db() as conn:
        conn.executemany(
            "INSERT OR IGNORE INTO users (level, username, password) VALUES (?, ?, ?)",
            [(LEVEL, u, p) for u, p in SEED_ACCOUNTS],
        )


def _provision_other_levels(
    username: str,
    password: str,
    response: Response,
    phone: str | None,
    mailbox: str | None,
) -> None:
    phone_device = ensure_phone(response, phone)
    mailbox_device = ensure_mailbox_device(response, mailbox)

    with db() as conn:
        for level in range(1, 6):
            existing = conn.execute(
                "SELECT id FROM users WHERE level = ? AND username = ?",
                (level, username),
            ).fetchone()
            if existing is not None:
                continue

            cur = conn.execute(
                "INSERT OR IGNORE INTO users (level, username, password) VALUES (?, ?, ?)",
                (level, username, hash_password(password)),
            )
            if cur.rowcount != 1:
                continue

            user_id = cur.lastrowid
            if level == 2:
                for _ in range(20):
                    number = f"+1 555 {secrets.randbelow(10_000_000):07d}"
                    number_row = conn.execute(
                        """INSERT OR IGNORE INTO sms_numbers (user_id, number, device)
                           VALUES (?, ?, ?)""",
                        (user_id, number, phone_device),
                    )
                    if number_row.rowcount == 1:
                        break
                else:
                    raise RuntimeError("could not allocate a phone number")
            elif level == 3:
                address = f"user{user_id}@demo.invalid"
                conn.execute(
                    "INSERT INTO email_addresses (user_id, address) VALUES (?, ?)",
                    (user_id, address),
                )
                conn.execute(
                    "INSERT INTO mailbox_grants (device, address) VALUES (?, ?)",
                    (mailbox_device, address),
                )
            elif level == 4:
                conn.execute(
                    "INSERT INTO totp_secrets (user_id, secret) VALUES (?, ?)",
                    (user_id, pyotp.random_base32()),
                )


class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=32)
    # Deliberately weak: any non-empty password is accepted.
    password: str = Field(min_length=1, max_length=128)


@router.post("/login")
def login(
    creds: Credentials,
    response: Response,
    phone: str | None = Cookie(default=None),
    mailbox: str | None = Cookie(default=None),
):
    # Deliberately insecure: no rate limiting or lockout, so guessing is unlimited.
    with db() as conn:
        # First login with a new username creates the account. INSERT OR IGNORE
        # also keeps this safe if two first logins arrive at the same moment.
        cur = conn.execute(
            "INSERT OR IGNORE INTO users (level, username, password) VALUES (?, ?, ?)",
            (LEVEL, creds.username, creds.password),
        )
        created = cur.rowcount == 1
        row = conn.execute(
            "SELECT id, password FROM users WHERE level = ? AND username = ?",
            (LEVEL, creds.username),
        ).fetchone()

    # Deliberately insecure: plaintext comparison against a plaintext column.
    if row["password"] != creds.password:
        raise HTTPException(status_code=401, detail="Invalid username or password")

    _provision_other_levels(creds.username, creds.password, response, phone, mailbox)
    set_session_cookie(response, create_session(row["id"]), LEVEL)
    return {"username": creds.username, "created": created}


@router.get("/me")
def me(session: str | None = Cookie(default=None, alias=session_cookie_name(LEVEL))):
    user = get_user_by_session(session)
    if user is None or user["level"] != LEVEL:
        raise HTTPException(status_code=401, detail="Not logged in")
    return {"username": user["username"], "level": user["level"]}


@router.post("/logout")
def logout(response: Response, session: str | None = Cookie(default=None, alias=session_cookie_name(LEVEL))):
    delete_session(session, LEVEL)
    clear_session_cookie(response, LEVEL)
    return {"ok": True}