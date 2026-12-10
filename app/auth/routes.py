import re

import bcrypt
from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import select

from ..extensions import db, limiter
from ..metrics import LOGIN_ATTEMPTS
from ..models import User
from ..security import audit

bp = Blueprint("auth", __name__)

USERNAME_RE = re.compile(r"^[a-z0-9._-]{3,32}$")
MIN_PASSWORD = 10
# Constant dummy hash so unknown users cost the same bcrypt time (prevents user enumeration by timing)
_DUMMY_HASH = bcrypt.hashpw(b"timing-equalizer", bcrypt.gensalt(rounds=12))


def _login_limit():
    return current_app.config["LOGIN_RATE_LIMIT"]


def _safe_next(target: str | None) -> str:
    # Only allow local relative paths -> prevents open redirect. isprintable() rejects tabs and newlines:
    # they are stripped later when the Location header is built, turning "/<tab>/host" into "//host".
    if (target and target.isprintable() and target.startswith("/") and not target.startswith("//")
            and "\\" not in target):
        return target
    return url_for("mail.folder", name="inbox")


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit(_login_limit, methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("mail.folder", name="inbox"))
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        user = db.session.scalar(select(User).where(User.username == username))
        if user is None:
            bcrypt.checkpw(password.encode(), _DUMMY_HASH)
            ok = False
        else:
            ok = user.check_password(password) and user.active
        if not ok:
            LOGIN_ATTEMPTS.labels("failure").inc()
            audit("login_failed", f"username={username[:32]}", user=user)
            flash("Invalid username or password.", "error")  # generic: no user enumeration
            return render_template("auth/login.html", username=username), 401
        session.clear()  # new session on login (session fixation)
        login_user(user, remember=bool(request.form.get("remember")))
        session.permanent = True
        LOGIN_ATTEMPTS.labels("success").inc()
        audit("login_success", user=user)
        return redirect(_safe_next(request.args.get("next")))
    return render_template("auth/login.html")


@bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("mail.folder", name="inbox"))
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        display = request.form.get("display_name", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        errors = []
        if not USERNAME_RE.match(username):
            errors.append("Username: 3-32 chars, lowercase letters, digits, . _ - only.")
        if not 1 <= len(display) <= 64:
            errors.append("Display name is required (max 64 chars).")
        if len(password) < MIN_PASSWORD:
            errors.append(f"Password must be at least {MIN_PASSWORD} characters.")
        if password != confirm:
            errors.append("Passwords do not match.")
        if not errors and db.session.scalar(select(User).where(User.username == username)):
            errors.append("This username is already taken.")
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("auth/register.html", username=username, display_name=display), 400
        user = User(username=username, display_name=display, role="user")
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        audit("register", user=user)
        flash("Account created. You can sign in now.", "success")
        return redirect(url_for("auth.login"))
    return render_template("auth/register.html")


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    audit("logout")
    logout_user()
    session.clear()
    return redirect(url_for("auth.login"))


@bp.route("/settings/theme", methods=["POST"])
@login_required
def set_theme():
    theme = request.form.get("theme") or (request.get_json(silent=True) or {}).get("theme")
    if theme not in ("dark", "light"):
        return {"error": "invalid theme"}, 400
    current_user.theme = theme
    db.session.commit()
    return {"theme": theme}


from ..extensions import login_manager  # noqa: E402


@login_manager.user_loader
def load_user(user_id: str):
    return db.session.get(User, int(user_id))
