import re

from fastapi.testclient import TestClient

from api.auth.level0 import seed
from api.db import db
from api.main import app
from api.passwords import verify_password
from tests.softkey import SoftKey


def login(client, username="dave", password="s3cret"):
    return client.post("/api/level0/login", json={"username": username, "password": password})


def test_first_login_creates_account(client):
    r = login(client)
    assert r.status_code == 200
    assert r.json() == {"username": "dave", "created": True}
    assert client.get("/api/level0/me").json() == {"username": "dave", "level": 0}


def test_new_account_is_provisioned_across_levels_and_visible_to_attacker(client):
    assert login(client).json()["created"] is True

    with db() as conn:
        rows = conn.execute(
            "SELECT level, id, password FROM users WHERE username = 'dave' ORDER BY level"
        ).fetchall()
        assert [row["level"] for row in rows] == list(range(6))
        assert rows[0]["password"] == "s3cret"
        assert all(verify_password("s3cret", row["password"]) for row in rows[1:])

        assert conn.execute(
            """SELECT 1 FROM sms_numbers WHERE user_id = ? AND device IS NOT NULL""",
            (rows[2]["id"],),
        ).fetchone()
        assert conn.execute(
            "SELECT 1 FROM email_addresses WHERE user_id = ?", (rows[3]["id"],)
        ).fetchone()
        totp = conn.execute(
            "SELECT confirmed FROM totp_secrets WHERE user_id = ?", (rows[4]["id"],)
        ).fetchone()
        assert totp["confirmed"] == 0
        assert conn.execute(
            "SELECT 1 FROM webauthn_credentials WHERE user_id = ?", (rows[5]["id"],)
        ).fetchone() is None

    dump = client.get("/api/level1/attacker/dump").json()
    assert any(row["username"] == "dave" for row in dump["rows"])

    level1_login = client.post(
        "/api/level1/login", json={"username": "dave", "password": "s3cret"}
    )
    assert level1_login.status_code == 200
    assert level1_login.json()["created"] is False

    level2_targets = client.get("/api/level2/attacker/targets").json()["targets"]
    level2_target = next(target for target in level2_targets if target["username"] == "dave")
    assert not level2_target["held_by_you"]
    assert client.post(
        "/api/level2/attacker/sim-swap", json={"username": "dave"}
    ).status_code == 200
    assert client.post(
        "/api/level2/login", json={"username": "dave", "password": "s3cret"}
    ).status_code == 200
    sms_messages = client.get("/api/level2/attacker/inbox").json()["messages"]
    sms_code = re.search(r"\b(\d{6})\b", sms_messages[0]["body"]).group(1)
    assert client.post("/api/level2/verify", json={"code": sms_code}).status_code == 200

    level3_targets = client.get("/api/level3/attacker/targets").json()["targets"]
    level3_target = next(target for target in level3_targets if target["username"] == "dave")
    assert not level3_target["mailbox_open"]
    assert client.post(
        "/api/level3/login", json={"username": "dave", "password": "s3cret"}
    ).status_code == 200
    assert client.post(
        "/api/level3/attacker/mailbox/open",
        json={"username": "dave", "password": "s3cret"},
    ).status_code == 200
    mail_messages = client.get("/api/level3/attacker/mailbox").json()["messages"]
    mail_code = re.search(r"\b(\d{6})\b", mail_messages[0]["body"]).group(1)
    assert client.post("/api/level3/verify", json={"code": mail_code}).status_code == 200

    assert any(
        row["username"] == "dave"
        for row in client.get("/api/level4/attacker/dump").json()["rows"]
    )

    stranger = TestClient(app)
    assert all(
        row["username"] != "dave"
        for row in stranger.get("/api/level1/attacker/dump").json()["rows"]
    )
    assert all(
        target["username"] != "dave"
        for target in stranger.get("/api/level2/attacker/targets").json()["targets"]
    )
    assert all(
        target["username"] != "dave"
        for target in stranger.get("/api/level3/attacker/targets").json()["targets"]
    )
    assert all(
        row["username"] != "dave"
        for row in stranger.get("/api/level4/attacker/dump").json()["rows"]
    )

    for level in (2, 3):
        response = client.post(
            f"/api/level{level}/login",
            json={"username": "dave", "password": "s3cret"},
        )
        assert response.status_code == 200
        assert response.json()["created"] is False
        assert response.json()["step"] == "code"

    level4_login = client.post(
        "/api/level4/login", json={"username": "dave", "password": "s3cret"}
    )
    assert level4_login.status_code == 200
    assert level4_login.json()["created"] is False
    assert level4_login.json()["step"] == "enroll"

    level5_login = client.post(
        "/api/level5/login", json={"username": "dave", "password": "s3cret"}
    )
    assert level5_login.status_code == 200
    assert level5_login.json()["created"] is False
    assert level5_login.json()["step"] == "register"
    key = SoftKey()
    registered = client.post(
        "/api/level5/register/finish",
        json={"credential": key.register(level5_login.json()["options"])},
    )
    assert registered.status_code == 200
    assert any(
        row["username"] == "dave"
        for row in client.get("/api/level5/attacker/dump").json()["rows"]
    )


def test_second_login_needs_same_password(client):
    login(client)
    assert login(client).json()["created"] is False
    assert login(client, password="wrong").status_code == 401


def test_me_requires_login(client):
    assert client.get("/api/level0/me").status_code == 401


def test_logout_invalidates_session_server_side(client):
    login(client)
    token = client.cookies.get("level0_session")
    client.post("/api/level0/logout")
    client.cookies.set("level0_session", token, path="/api/level0")  # replay the old cookie
    assert client.get("/api/level0/me").status_code == 401


def test_password_is_stored_in_plaintext(client):
    """The lesson of Level 0: anyone who reads the database reads the passwords."""
    login(client)
    with db() as conn:
        row = conn.execute("SELECT password FROM users WHERE username = 'dave'").fetchone()
    assert row["password"] == "s3cret"


def test_seed_accounts_exist_and_are_weak(client):
    seed()
    seed()  # idempotent
    assert login(client, "admin", "admin123").status_code == 200


def test_no_rate_limit(client):
    seed()
    for i in range(50):
        assert login(client, "admin", f"guess{i}").status_code == 401
    assert login(client, "admin", "admin123").status_code == 200  # never locked out