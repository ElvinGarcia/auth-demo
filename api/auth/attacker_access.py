from api.db import db
from api.passwords import verify_password
from api.sessions import get_user_by_session


def level0_linked_user(level: int, level0_session: str | None) -> dict | None:
    owner = get_user_by_session(level0_session)
    if owner is None or owner["level"] != 0:
        return None

    with db() as conn:
        level0_user = conn.execute(
            "SELECT password FROM users WHERE id = ? AND level = 0", (owner["id"],)
        ).fetchone()
        user = conn.execute(
            "SELECT id, username, password FROM users WHERE level = ? AND username = ?",
            (level, owner["username"]),
        ).fetchone()

    if level0_user is None or user is None:
        return None
    if not verify_password(level0_user["password"], user["password"]):
        return None
    return {"id": user["id"], "username": user["username"]}
