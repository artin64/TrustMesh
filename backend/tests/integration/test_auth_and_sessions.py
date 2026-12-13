import re

from fastapi.testclient import TestClient

from app.main import app
from tests.integration.conftest import PASSWORD, Actor


def login(c, email, password):
    return c.post("/api/auth/login", json={"email": email, "password": password})


def test_login_me_logout(world):
    me = world.a.c.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["active_organization"]["role"] == "owner"
    assert "incident:read" in me.json()["permissions"]
    assert world.a.c.post("/api/auth/logout").status_code == 204
    assert world.a.c.get("/api/auth/me").status_code == 401


def test_session_cookie_flags():
    c = TestClient(app)
    Actor("cookie@example.com", "Cookie Org", "cookie-org").signup()
    r = login(c, "cookie@example.com", PASSWORD)
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie and "path=/" in cookie


def test_wrong_password_and_unknown_user_are_indistinguishable(world):
    c = TestClient(app)
    r1 = login(c, world.a.email, "wrong-password-123")
    r2 = login(c, "nobody@example.com", "wrong-password-123")
    assert r1.status_code == r2.status_code == 401
    assert r1.json()["error"]["message"] == r2.json()["error"]["message"]


def test_account_locks_after_repeated_failures(world):
    c = TestClient(app)
    for _ in range(5):
        assert login(c, world.a.email, "wrong-password-123").status_code == 401
    assert login(c, world.a.email, PASSWORD).status_code == 401, "correct password is refused while locked"


def test_state_changing_requests_need_the_csrf_token(world):
    a = world.a
    token = a.c.headers.pop("X-CSRF-Token")
    r = a.c.post("/api/incidents", json={"title": "Valid title"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "csrf_failed"
    a.c.headers["X-CSRF-Token"] = "0" * 64
    assert a.c.post("/api/incidents", json={"title": "Valid title"}).status_code == 403
    a.c.headers["X-CSRF-Token"] = token
    assert a.c.post("/api/incidents", json={"title": "Valid title"}).status_code == 201


def test_foreign_origin_is_rejected(world):
    r = world.a.c.post("/api/incidents", json={"title": "Valid title"}, headers={"Origin": "https://evil.example.com"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "origin_not_allowed"


def test_unauthenticated_requests_are_rejected():
    c = TestClient(app)
    for path in ("/api/incidents", "/api/dashboard", "/api/members", "/api/audit/logs", "/api/evidence",
                 "/api/integration/status", "/api/notifications"):
        assert c.get(path).status_code == 401, path


def test_weak_password_and_validation_never_echo_secrets():
    c = TestClient(app)
    r = c.post("/api/auth/register", json={"email": "weak@example.com", "full_name": "Weak User", "password": "short"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "weak_password"
    secret = "SuperSecretValue12345"
    r = c.post("/api/auth/register", json={"email": "not-an-email", "full_name": "X Y", "password": secret})
    assert r.status_code == 422 and secret not in r.text


def test_unknown_request_fields_are_rejected(world):
    r = world.a.c.post("/api/incidents", json={"title": "Valid title", "reporting_organization_id": world.b.org_id})
    assert r.status_code == 422


def test_password_reset_is_single_use_and_revokes_sessions(world, monkeypatch):
    import app.modules.auth.service as svc
    sent = {}
    monkeypatch.setattr(svc, "try_send_email", lambda settings, to, subject, body: sent.update(to=to, body=body) or True)
    c = TestClient(app)
    assert c.post("/api/auth/password-reset/request", json={"email": world.a.email}).status_code == 202
    token = re.search(r"token=([\w\-]+)", sent["body"]).group(1)
    new = "a brand new passphrase 2026"
    assert c.post("/api/auth/password-reset/confirm", json={"token": token, "new_password": new}).status_code == 204
    assert c.post("/api/auth/password-reset/confirm", json={"token": token, "new_password": new}).status_code == 400
    assert world.a.c.get("/api/auth/me").status_code == 401, "existing sessions were revoked"
    assert login(c, world.a.email, PASSWORD).status_code == 401
    assert login(c, world.a.email, new).status_code == 200
    sent.clear()
    assert c.post("/api/auth/password-reset/request", json={"email": "ghost@example.com"}).status_code == 202
    assert not sent, "unknown accounts get the same response and no e-mail"


def test_sessions_can_be_listed_and_revoked(world):
    other = TestClient(app)
    assert login(other, world.a.email, PASSWORD).status_code == 200
    sessions = world.a.c.get("/api/auth/sessions").json()["items"]
    assert len(sessions) >= 2 and sum(1 for s in sessions if s["current"]) == 1
    victim = next(s for s in sessions if not s["current"])
    assert world.a.c.delete(f"/api/auth/sessions/{victim['id']}").status_code == 204
    assert other.get("/api/auth/me").status_code == 401


def test_change_password_revokes_other_sessions(world):
    other = TestClient(app)
    assert login(other, world.a.email, PASSWORD).status_code == 200
    r = world.a.c.post("/api/auth/change-password", json={"current_password": PASSWORD, "new_password": "another long passphrase 99"})
    assert r.status_code == 204
    assert other.get("/api/auth/me").status_code == 401
    assert world.a.c.get("/api/auth/me").status_code == 200
