import os
import secrets

from fastapi import APIRouter, Cookie, HTTPException, Response
from pydantic import BaseModel, Field

from api.auth.attacker_access import level0_linked_user
from api.auth.level2 import COOKIE_SECURE, LEVEL, SEED_ACCOUNTS
from api.db import db
from api.sessions import get_user_by_session, session_cookie_name

router = APIRouter(prefix="/api/level2/attacker", tags=["level2-attacker"])
ATTACKER_PHONE_COOKIE = "attacker_phone"


def _ensure_attacker_phone(response: Response, phone: str | None) -> str:
    if phone:
        return phone
    phone = secrets.token_urlsafe(16)
    response.set_cookie(
        ATTACKER_PHONE_COOKIE,
        phone,
        httponly=True,
        samesite="lax",
        secure=COOKIE_SECURE,
        max_age=365 * 24 * 3600,
        path="/api/level2/attacker",
    )
    return phone


def _enabled() -> bool:
    # Set ATTACKER_VIEW=0 to switch the whole attacker view off.
    return os.environ.get("ATTACKER_VIEW", "1") == "1"


def _allowed_usernames(
    session: str | None,
    level0_session: str | None,
) -> set[str]:
    """Seeded accounts, plus this caller's Level 0-linked or Level 2 account."""
    allowed = {u for u, _ in SEED_ACCOUNTS}
    me = get_user_by_session(session)
    if me and me["level"] == LEVEL:
        allowed.add(me["username"])
    linked_user = level0_linked_user(LEVEL, level0_session)
    if linked_user:
        allowed.add(linked_user["username"])
    return allowed


@router.get("/targets")
def targets(response: Response, session: str | None = Cookie(default=None, alias=session_cookie_name(LEVEL)),
            attacker_phone: str | None = Cookie(default=None, alias=ATTACKER_PHONE_COOKIE),
            level0_session: str | None = Cookie(default=None, alias=session_cookie_name(0))):
    if not _enabled():
        raise HTTPException(status_code=404, detail="Not found")
    device = _ensure_attacker_phone(response, attacker_phone)
    allowed = _allowed_usernames(session, level0_session)
    marks = ",".join("?" * len(allowed))  # only "?" placeholders, never user input
    with db() as conn:
        rows = conn.execute(
            f"""SELECT u.username, n.number, n.device FROM users u
                JOIN sms_numbers n ON n.user_id = u.id
                WHERE u.level = ? AND u.username IN ({marks}) ORDER BY u.id""",
            (LEVEL, *sorted(allowed)),
        ).fetchall()
    return {"targets": [
        {"username": r["username"], "number": r["number"], "held_by_you": r["device"] == device}
        for r in rows
    ]}


@router.get("/inbox")
def inbox(response: Response,
          attacker_phone: str | None = Cookie(default=None, alias=ATTACKER_PHONE_COOKIE)):
    if not _enabled():
        raise HTTPException(status_code=404, detail="Not found")
    device = _ensure_attacker_phone(response, attacker_phone)
    with db() as conn:
        rows = conn.execute(
            """SELECT o.number, o.body, o.created_at FROM sms_outbox o
               JOIN sms_numbers n ON n.number = o.number
               WHERE n.device = ? ORDER BY o.id DESC LIMIT 20""",
            (device,),
        ).fetchall()
    return {"messages": [dict(row) for row in rows]}


class SwapBody(BaseModel):
    username: str = Field(min_length=1, max_length=32)


@router.post("/sim-swap")
def sim_swap(body: SwapBody, response: Response, session: str | None = Cookie(default=None, alias=session_cookie_name(LEVEL)),
             attacker_phone: str | None = Cookie(default=None, alias=ATTACKER_PHONE_COOKIE),
             level0_session: str | None = Cookie(default=None, alias=session_cookie_name(0))):
    """Simulates a carrier moving the victim's number onto the attacker's SIM."""
    if not _enabled():
        raise HTTPException(status_code=404, detail="Not found")
    if body.username not in _allowed_usernames(session, level0_session):
        raise HTTPException(
            status_code=403,
            detail="Only seeded demo accounts or your own account can be targeted",
        )
    device = _ensure_attacker_phone(response, attacker_phone)
    with db() as conn:
        cur = conn.execute(
            """UPDATE sms_numbers SET device = ? WHERE user_id =
               (SELECT id FROM users WHERE level = ? AND username = ?)""",
            (device, LEVEL, body.username),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="No such account")
        number = conn.execute(
            """SELECT number FROM sms_numbers WHERE user_id =
               (SELECT id FROM users WHERE level = ? AND username = ?)""",
            (LEVEL, body.username),
        ).fetchone()["number"]
    return {"username": body.username, "number": number, "held_by_you": True}
