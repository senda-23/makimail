import pytest

from app.extensions import db
from app.models import AuditLog, User

from .conftest import PASSWORD, login


def test_register_then_login(client):
    r = client.post("/register", data={"username": "dora", "display_name": "Dora",
                                       "password": "longenough123", "confirm": "longenough123"})
    assert r.status_code == 302
    assert login(client, "dora", "longenough123").status_code == 302


def test_register_rejects_weak_password(client):
    r = client.post("/register", data={"username": "eve", "display_name": "Eve", "password": "short", "confirm": "short"})
    assert r.status_code == 400


def test_password_is_bcrypt_hashed(app):
    u = db.session.query(User).filter_by(username="alice").one()
    assert u.password_hash.startswith("$2b$12$")
    assert PASSWORD not in u.password_hash


def test_bad_login_is_generic_and_audited(client):
    r = login(client, "alice", "wrong-password")
    assert r.status_code == 401
    assert b"Invalid username or password" in r.data
    assert db.session.query(AuditLog).filter_by(action="login_failed").count() == 1


def test_login_rate_limit(client):
    codes = [login(client, "alice", "wrong").status_code for _ in range(6)]
    assert codes[:5] == [401] * 5
    assert codes[5] == 429


def test_open_redirect_blocked(client):
    r = client.post("/login?next=//evil.example", data={"username": "alice", "password": PASSWORD})
    assert "evil.example" not in r.headers["Location"]


@pytest.mark.parametrize("target", ["/\t/evil.example", "/\n/evil.example", "/\r/evil.example", "/\\evil.example",
                                    "https://evil.example"])
def test_open_redirect_variants_blocked(client, target):
    r = client.post("/login", query_string={"next": target}, data={"username": "alice", "password": PASSWORD})
    assert r.headers["Location"] == "/mail/inbox"


def test_pages_require_login(client):
    r = client.get("/mail/inbox")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_admin_pages_forbidden_for_users(client):
    login(client, "alice")
    assert client.get("/admin/audit").status_code == 403
    assert client.get("/admin/users").status_code == 403


def test_admin_can_see_audit(client):
    login(client, "admin")
    assert client.get("/admin/audit").status_code == 200


def test_theme_saved(client, app):
    login(client, "alice")
    assert client.post("/settings/theme", data={"theme": "light"}).status_code == 200
    assert db.session.query(User).filter_by(username="alice").one().theme == "light"
    assert client.post("/settings/theme", data={"theme": "<script>"}).status_code == 400
