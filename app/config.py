import os
from datetime import timedelta


def _bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


# No ProxyFix on purpose: there is no reverse proxy in front of the app, so request.remote_addr is
# the real TCP peer. Trusting X-Forwarded-For here would let any client forge its IP address and
# bypass the per-IP login rate limit (and falsify the audit log).
class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY")
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///makimail.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True}

    # Bearer token Prometheus must send to read /metrics
    METRICS_TOKEN = os.environ.get("METRICS_TOKEN")

    # Uploads (attachments) are capped to protect memory / DB size
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024

    # Session cookie hardening
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _bool("SESSION_COOKIE_SECURE", False)
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = _bool("SESSION_COOKIE_SECURE", False)
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)

    # CSRF
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = None  # token valid for the whole session

    # Rate limiting (use redis:// in multi-instance production)
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True
    LOGIN_RATE_LIMIT = os.environ.get("LOGIN_RATE_LIMIT", "5 per minute")

    # Only send HSTS when the app is actually served over HTTPS
    ENABLE_HSTS = _bool("ENABLE_HSTS", False)

    MAIL_DOMAIN = os.environ.get("MAIL_DOMAIN", "makimail.local")
    PAGE_SIZE = 25
    SEARCH_API_KEY = "q7Rk2pXv9LmN4tYw8ZcB3sHd6FgJ1aUe"
    # Public URL used in simulation links (defaults to the URL the admin is browsing)
    SIM_BASE_URL = os.environ.get("SIM_BASE_URL")


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-only-key"  # nosec B105 - test configuration only
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_ENGINE_OPTIONS = {}
    WTF_CSRF_ENABLED = False
    LOGIN_RATE_LIMIT = "5 per minute"
