import base64
import time
from datetime import timedelta

import pytest

from app import totp
from app.models import AuditLog, Notice, User, db, utcnow

SECRET = totp.new_secret()


def make_bg(username="glass", password="correct horse battery staple", active=True):
    u = User(email=f"{username}@breakglass.local", name="Break-glass admin", role="admin",
             is_breakglass=True, username=username, totp_secret=SECRET, active=active)
    u.set_password(password)
    db.session.add(u)
    db.session.commit()
    return u


def code(offset_steps=0):
    return totp.code_at(SECRET, totp.current_step() + offset_steps)


def sign_in(client, username="glass", password="correct horse battery staple", c=None):
    return client.post("/auth/break-glass", data={"username": username, "password": password,
                                                  "code": c if c is not None else code()})


def test_totp_matches_the_rfc_6238_test_vector():
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp.code_at(secret, 59 // 30) == "287082"          # RFC 6238 appendix B, T=59
    assert totp.code_at(secret, 1111111109 // 30) == "081804"  # T=1111111109


def test_totp_accepts_one_step_of_drift_and_refuses_replay():
    now = time.time()
    step = totp.current_step(now)
    assert totp.verify(SECRET, totp.code_at(SECRET, step - 1), now=now) == step - 1
    assert totp.verify(SECRET, totp.code_at(SECRET, step - 2), now=now) is None
    assert totp.verify(SECRET, totp.code_at(SECRET, step), last_step=step, now=now) is None
    assert totp.verify(SECRET, "12345x", now=now) is None


def test_page_does_not_exist_without_an_account(client):
    assert client.get("/auth/break-glass").status_code == 404
    assert b"Emergency sign-in" not in client.get("/login").data


def test_kill_switch_turns_it_off(app, client):
    make_bg()
    app.config["BREAKGLASS_ENABLED"] = False
    assert client.get("/auth/break-glass").status_code == 404


def test_sign_in_needs_password_and_code_and_alerts(client):
    make_bg()
    assert b"Emergency sign-in" in client.get("/login").data
    r = sign_in(client)
    assert r.status_code == 302 and r.headers["Location"].endswith("/")
    page = client.get("/").data
    assert b"Break-glass session." in page
    assert AuditLog.query.filter_by(action="breakglass_sign_in").count() == 1
    alert = Notice.query.filter_by(kind="breakglass_alert").one()
    assert "sign in" in alert.subject and alert.to_addrs == "security-team@example.org"


@pytest.mark.parametrize("password,c", [("wrong password here!", None), ("correct horse battery staple", "000000")])
def test_any_wrong_part_gets_the_same_answer(client, password, c):
    make_bg()
    r = sign_in(client, password=password, c=c)
    assert r.status_code == 401 and b"Those details didn&#39;t work." in r.data


def test_lockout_after_repeated_failures_then_even_right_details_wait(app, client):
    u = make_bg()
    for _ in range(app.config["LOGIN_MAX_ATTEMPTS"]):
        sign_in(client, c="000000")
    assert u.is_locked_out()
    assert sign_in(client).status_code == 429
    assert Notice.query.filter_by(kind="breakglass_alert", subject="Fettle break-glass lockout").count() == 1


def test_a_used_code_cannot_be_replayed(client):
    make_bg()
    c = code()
    assert sign_in(client, c=c).status_code == 302
    client.post("/logout")
    assert sign_in(client, c=c).status_code == 401


def test_session_ends_after_the_time_limit(app, client):
    make_bg()
    sign_in(client)
    with client.session_transaction() as s:
        s["breakglass_at"] = (utcnow() - timedelta(minutes=app.config["BREAKGLASS_SESSION_MINUTES"] + 1)).isoformat()
    r = client.get("/")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_disabled_account_cannot_sign_in(client):
    make_bg(active=False)
    assert client.get("/auth/break-glass").status_code == 404


def test_entra_can_never_sign_in_as_the_break_glass_account(app):
    from app.routes.auth import _sign_in
    make_bg()
    with app.test_request_context():
        assert _sign_in("glass@breakglass.local", "Someone", "admin") is None
    assert AuditLog.query.filter_by(action="sign_in_refused").count() == 1


def test_create_command_enrols_password_and_authenticator(app, monkeypatch):
    monkeypatch.setattr(totp, "new_secret", lambda: SECRET)
    passwords = iter(["short", "a long enough password 1", "a long enough password 1"])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(passwords))
    runner = app.test_cli_runner()
    result = runner.invoke(args=["breakglass", "create", "Glass"], input=code() + "\n")
    assert "created" in result.output, result.output
    u = User.query.filter_by(is_breakglass=True).one()
    assert u.username == "glass" and u.role == "admin" and u.check_password("a long enough password 1")
    assert u.totp_secret == SECRET and u.totp_last_step is not None
    again = runner.invoke(args=["breakglass", "create", "other"])
    assert "already exists" in again.output
