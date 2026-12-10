"""Security headers, audit logging and access-control helpers."""
import logging
from functools import wraps

from flask import abort, current_app, request
from flask_login import current_user

from .extensions import db
from .models import AuditLog

log = logging.getLogger("makimail.audit")

CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


def set_security_headers(response):
    h = response.headers
    h.setdefault("Content-Security-Policy", CSP)
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
    h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    h.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    if current_app.config.get("ENABLE_HSTS"):
        h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    # Authenticated pages must never be cached by shared caches
    if current_user.is_authenticated:
        h.setdefault("Cache-Control", "no-store")
    h.pop("Server", None)
    return response


def client_ip() -> str:
    return request.remote_addr or "-"


def audit(action: str, detail: str = "", user=None, commit: bool = True) -> None:
    """Persist a security-relevant event and also emit it as a structured log line."""
    u = user if user is not None else (current_user if current_user.is_authenticated else None)
    entry = AuditLog(
        user_id=getattr(u, "id", None),
        username=getattr(u, "username", None),
        action=action,
        ip=client_ip(),
        detail=detail[:500],
    )
    db.session.add(entry)
    if commit:
        db.session.commit()
    log.info("audit", extra={"event": action, "user": entry.username, "ip": entry.ip, "detail": entry.detail})


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated:
            return current_app.login_manager.unauthorized()
        if not current_user.is_admin:
            audit("access_denied", f"admin route {request.path}")
            abort(403)
        return view(*args, **kwargs)

    return wrapper
