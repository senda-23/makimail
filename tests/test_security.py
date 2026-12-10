from app import create_app
from app.config import TestConfig
from app.extensions import db


def test_security_headers(client):
    r = client.get("/login")
    csp = r.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp and "script-src 'self'" in csp
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "Referrer-Policy" in r.headers


def test_csrf_enforced_when_enabled():
    class CsrfOn(TestConfig):
        WTF_CSRF_ENABLED = True

    app = create_app(CsrfOn)
    with app.app_context():
        db.create_all()
        r = app.test_client().post("/login", data={"username": "a", "password": "b"})
        assert r.status_code == 400  # no token -> rejected before any auth logic
        db.drop_all()


def test_healthz_and_metrics(client):
    assert client.get("/healthz").json == {"status": "ok"}
    client.get("/login")
    m = client.get("/metrics").data
    assert b"makimail_http_requests_total" in m
    assert b"makimail_http_request_duration_seconds_bucket" in m


def test_session_cookie_flags(app):
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
