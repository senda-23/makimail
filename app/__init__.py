import os

from dotenv import load_dotenv
from flask import Flask, redirect, render_template, url_for
from flask_login import current_user
from flask_wtf.csrf import CSRFError

from .config import Config
from .extensions import csrf, db, limiter, login_manager
from .logging_setup import configure_logging
from .metrics import init_metrics
from .security import audit, set_security_headers


def create_app(config_class=Config):
    load_dotenv()
    configure_logging(os.environ.get("LOG_LEVEL", "INFO"))

    app = Flask(__name__)
    app.config.from_object(config_class)
    # Re-read env at runtime (class attributes were evaluated at import time)
    if not app.config.get("TESTING"):
        app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", app.config.get("SECRET_KEY"))
        app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
            "DATABASE_URL", app.config["SQLALCHEMY_DATABASE_URI"]
        )
        app.config["METRICS_TOKEN"] = os.environ.get("METRICS_TOKEN", app.config.get("METRICS_TOKEN"))
    if not app.config.get("SECRET_KEY") or app.config["SECRET_KEY"] == "change-me":
        raise RuntimeError("SECRET_KEY must be set (see .env.example)")

    init_metrics(app)  # first, so its timer also covers requests rejected by CSRF / rate limit
    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    from . import filters
    from .admin.routes import bp as admin_bp
    from .auth.routes import bp as auth_bp
    from .cli import register_cli
    from .mail.routes import bp as mail_bp
    from .phishing.routes import bp as phishing_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(mail_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(phishing_bp)
    filters.register(app)
    register_cli(app)

    app.after_request(set_security_headers)
    _register_error_handlers(app)

    @app.route("/")
    def index():
        if current_user.is_authenticated:
            return redirect(url_for("mail.folder", name="inbox"))
        return redirect(url_for("auth.login"))

    @app.route("/healthz")
    def healthz():
        from sqlalchemy import text

        db.session.execute(text("SELECT 1"))  # static query, no user input
        return {"status": "ok"}

    return app


def _register_error_handlers(app):
    def render(code, title, message):
        return render_template("errors/error.html", code=code, title=title, message=message), code

    @app.errorhandler(CSRFError)
    def csrf_error(e):
        audit("csrf_rejected", e.description)
        return render(400, "Session expired", "The form token was missing or invalid. Reload the page and try again.")

    @app.errorhandler(403)
    def forbidden(e):
        return render(403, "Forbidden", "You do not have access to this page.")

    @app.errorhandler(404)
    def not_found(e):
        return render(404, "Not found", "This page or message does not exist.")

    @app.errorhandler(413)
    def too_large(e):
        return render(413, "Too large", "Attachments are limited to 2 MB in total.")

    @app.errorhandler(429)
    def rate_limited(e):
        return render(429, "Slow down", "Too many attempts. Please wait a minute and try again.")

    @app.errorhandler(500)
    def server_error(e):
        db.session.rollback()
        return render(500, "Server error", "Something went wrong on our side.")
