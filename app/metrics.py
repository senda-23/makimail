"""Prometheus instrumentation: RED metrics (Rate, Errors, Duration) + business counters."""
import hmac
import logging
import time
import uuid

from flask import Blueprint, Response, current_app, g, request
from flask_login import current_user
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

bp = Blueprint("metrics", __name__)
log = logging.getLogger("makimail.http")

# Label by Flask endpoint name (bounded) instead of raw path (unbounded -> cardinality explosion)
HTTP_REQUESTS = Counter("makimail_http_requests_total", "HTTP requests", ["method", "endpoint", "status"])
HTTP_LATENCY = Histogram(
    "makimail_http_request_duration_seconds",
    "HTTP request latency",
    ["endpoint"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5),
)
LOGIN_ATTEMPTS = Counter("makimail_login_attempts_total", "Login attempts", ["result"])
MAILS_SENT = Counter("makimail_mails_sent_total", "Mails sent")
PHISHING_SCANS = Counter("makimail_phishing_scans_total", "Messages analysed", ["verdict"])
PHISHING_RULE_HITS = Counter("makimail_phishing_rule_hits_total", "Detector rules triggered", ["rule"])
PHISHING_REPORTS = Counter("makimail_phishing_reports_total", "Messages reported by users")
QUARANTINE_RELEASES = Counter("makimail_quarantine_releases_total", "Messages released from quarantine")
CAMPAIGN_MAILS = Counter("makimail_campaign_mails_total", "Simulated phishing mails sent")
CAMPAIGN_CLICKS = Counter("makimail_campaign_clicks_total", "Clicks on simulated phishing links")
for _verdict in ("low", "medium", "high"):  # export 0 from the start so rates and alerts work
    PHISHING_SCANS.labels(_verdict)


def _before():
    g.start = time.perf_counter()
    g.request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:16]


def _after(response):
    if request.endpoint in ("metrics.metrics", "static"):
        return response
    duration = time.perf_counter() - g.get("start", time.perf_counter())
    endpoint = request.endpoint or "unknown"
    HTTP_REQUESTS.labels(request.method, endpoint, str(response.status_code)).inc()
    HTTP_LATENCY.labels(endpoint).observe(duration)
    request_id = g.get("request_id") or uuid.uuid4().hex[:16]
    response.headers["X-Request-ID"] = request_id
    log.info(
        "request",
        extra={
            "request_id": request_id,
            "method": request.method,
            "path": request.path,
            "endpoint": endpoint,
            "status": response.status_code,
            "duration_ms": round(duration * 1000, 2),
            "user": current_user.username if current_user.is_authenticated else None,
            "ip": request.remote_addr,
        },
    )
    return response


def init_metrics(app):
    app.before_request(_before)
    app.after_request(_after)
    app.register_blueprint(bp)


def _authorized() -> bool:
    header = request.headers.get("Authorization", "")
    if not header and current_app.config.get("TESTING"):
        return True  # unit tests read the counters without a token
    token = current_app.config.get("METRICS_TOKEN")
    if not token:
        return False  # fail closed: no token configured means nobody can scrape
    # compare_digest takes the same time whatever the number of matching characters (no timing leak)
    return hmac.compare_digest(header.encode(), f"Bearer {token}".encode())


@bp.route("/metrics")
def metrics():
    if not _authorized():
        return Response("Unauthorized\n", 401, {"WWW-Authenticate": "Bearer"}, mimetype="text/plain")
    return Response(generate_latest(), mimetype=CONTENT_TYPE_LATEST)
