import os
import secrets

from fastapi import APIRouter, Cookie, HTTPException, Response

from api.auth.attacker_access import level0_linked_user
from api.auth.level3 import COOKIE_SECURE, Credentials, LEVEL, SEED_ACCOUNTS
from api.db import db
from api.passwords import DUMMY_HASH, verify_password
from api.sessions import get_user_by_session, session_cookie_name

router = APIRouter(prefix="/api/level3/attacker", tags=["level3-attacker"])
ATTACKER_MAILBOX_COOKIE = "attacker_mailbox"


def _enabled() -> bool:
    # Set ATTACKER_VIEW=0 to switch the whole attacker view off.
    return os.environ.get("ATTACKER_VIEW", "1") == "1"


def _ensure_attacker_mailbox(response: Response, mailbox: str | None) -> str:
    if mailbox:
        return mailbox
    mailbox = secrets.token_urlsafe(16)
    response.set_cookie(
        ATTACKER_MAILBOX_COOKIE,
        mailbox,
        httponly=True,
        samesite="lax",
        secure=COOKIE_SECURE,
        max_age=365 * 24 * 3600,
        path="/api/level3/attacker",
    )
    return mailbox


def _allowed_usernames(
    session: str | None,
    level0_session: str | None,
) -> set[str]:
    allowed = {username for username, _ in SEED_ACCOUNTS}
    me = get_user_by_session(session)
    if me and me["level"] == LEVEL:
        allowed.add(me["username"])
    linked_user = level0_linked_user(LEVEL, level0_session)
    if linked_user:
        allowed.add(linked_user["username"])
    return allowed


@router.get("/targets")
def targets(response: Response, session: str | None = Cookie(default=None, alias=session_cookie_name(LEVEL)),
            attacker_mailbox: str | None = Cookie(default=None, alias=ATTACKER_MAILBOX_COOKIE),
            level0_session: str | None = Cookie(default=None, alias=session_cookie_name(0))):
    """Seeded accounts, plus this caller's Level 0-linked or Level 3 account."""
    if not _enabled():
        raise HTTPException(status_code=404, detail="Not found")
    device = _ensure_attacker_mailbox(response, attacker_mailbox)
    allowed = _allowed_usernames(session, level0_session)
    marks = ",".join("?" * len(allowed))  # only "?" placeholders, never user input
    with db() as conn:
        rows = conn.execute(
            f"""SELECT u.username, a.address,
                       EXISTS(SELECT 1 FROM mailbox_grants g
                              WHERE g.device = ? AND g.address = a.address) AS opened
                FROM users u JOIN email_addresses a ON a.user_id = u.id
                WHERE u.level = ? AND u.username IN ({marks}) ORDER BY u.id""",
            (device, LEVEL, *sorted(allowed)),
        ).fetchall()
    return {"targets": [
        {"username": r["username"], "address": r["address"], "mailbox_open": bool(r["opened"])}
        for r in rows
    ]}


@router.get("/mailbox")
def mailbox(
    response: Response,
    attacker_mailbox: str | None = Cookie(default=None, alias=ATTACKER_MAILBOX_COOKIE),
):
    if not _enabled():
        raise HTTPException(status_code=404, detail="Not found")
    device = _ensure_attacker_mailbox(response, attacker_mailbox)
    with db() as conn:
        rows = conn.execute(
            """SELECT o.address, o.subject, o.body, o.created_at FROM email_outbox o
               JOIN mailbox_grants g ON g.address = o.address
               WHERE g.device = ? ORDER BY o.id DESC LIMIT 20""",
            (device,),
        ).fetchall()
        addresses = conn.execute(
            "SELECT address FROM mailbox_grants WHERE device = ? ORDER BY address",
            (device,),
        ).fetchall()
    return {"addresses": [row["address"] for row in addresses],
            "messages": [dict(row) for row in rows]}


@router.post("/mailbox/open")
def open_mailbox(
    creds: Credentials,
    response: Response,
    session: str | None = Cookie(default=None, alias=session_cookie_name(LEVEL)),
    level0_session: str | None = Cookie(default=None, alias=session_cookie_name(0)),
    attacker_mailbox: str | None = Cookie(default=None, alias=ATTACKER_MAILBOX_COOKIE),
):
    if not _enabled():
        raise HTTPException(status_code=404, detail="Not found")
    if creds.username not in _allowed_usernames(session, level0_session):
        raise HTTPException(status_code=403, detail="This account is not an allowed demo target")

    with db() as conn:
        row = conn.execute(
            """SELECT u.password, a.address FROM users u
               JOIN email_addresses a ON a.user_id = u.id
               WHERE u.level = ? AND u.username = ?""",
            (LEVEL, creds.username),
        ).fetchone()
    ok = verify_password(creds.password, row["password"] if row else DUMMY_HASH)
    if row is None or not ok:
        raise HTTPException(status_code=401, detail="Invalid username or password")

    device = _ensure_attacker_mailbox(response, attacker_mailbox)
    with db() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO mailbox_grants (device, address) VALUES (?, ?)",
            (device, row["address"]),
        )
    return {"address": row["address"]}
