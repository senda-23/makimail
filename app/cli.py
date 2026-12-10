"""Admin CLI: `flask --app wsgi init-db` and `flask --app wsgi seed`."""
import os
import secrets

import click

from .extensions import db
from .models import User


def register_cli(app):
    @app.cli.command("init-db")
    def init_db():
        """Create all tables (idempotent)."""
        db.create_all()
        click.echo("Database tables created.")

    @app.cli.command("seed")
    def seed():
        """Create demo accounts. Password comes from SEED_PASSWORD (never hardcoded)."""
        db.create_all()
        password = os.environ.get("SEED_PASSWORD") or secrets.token_urlsafe(12)
        accounts = [
            ("admin", "makiMail Admin", "admin"),
            ("alice", "Alice Martin", "user"),
            ("bob", "Bob Trabelsi", "user"),
            ("charlie", "Charlie Ben Ali", "user"),
        ]
        created = 0
        for username, display, role in accounts:
            if db.session.query(User).filter_by(username=username).first():
                continue
            u = User(username=username, display_name=display, role=role)
            u.set_password(password)
            db.session.add(u)
            created += 1
        db.session.commit()
        click.echo(f"{created} account(s) created.")
        if created and not os.environ.get("SEED_PASSWORD"):
            click.echo(f"Generated password for all demo accounts: {password}")

    @app.cli.command("make-admin")
    @click.argument("username")
    def make_admin(username):
        """Promote an existing user to admin."""
        u = db.session.query(User).filter_by(username=username).first()
        if not u:
            raise click.ClickException("No such user")
        u.role = "admin"
        db.session.commit()
        click.echo(f"{username} is now admin.")
