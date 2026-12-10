"""/metrics must only be readable with the bearer token (outside unit tests)."""
import pytest

TOKEN = "unit-test-metrics-token"  # nosec B105 - test fixture


@pytest.fixture
def secured(app):
    app.config.update(TESTING=False, METRICS_TOKEN=TOKEN)
    return app.test_client()


@pytest.mark.parametrize("headers", [
    {},
    {"Authorization": "Bearer wrong"},
    {"Authorization": TOKEN},
    {"Authorization": f"Basic {TOKEN}"},
])
def test_metrics_rejects_missing_or_bad_token(secured, headers):
    r = secured.get("/metrics", headers=headers)
    assert r.status_code == 401
    assert b"makimail_" not in r.data


def test_metrics_accepts_good_token(secured):
    r = secured.get("/metrics", headers={"Authorization": f"Bearer {TOKEN}"})
    assert r.status_code == 200 and b"makimail_login_attempts_total" in r.data


def test_metrics_fails_closed_without_configured_token(app):
    app.config.update(TESTING=False, METRICS_TOKEN=None)
    r = app.test_client().get("/metrics", headers={"Authorization": "Bearer None"})
    assert r.status_code == 401
