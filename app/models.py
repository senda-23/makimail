import json
from datetime import datetime, timezone

import bcrypt
from flask import current_app
from flask_login import UserMixin

from .extensions import db

INBOX, SENT, DRAFTS, TRASH, QUARANTINE = "inbox", "sent", "drafts", "trash", "quarantine"
STARRED = "starred"  # virtual folder (flag on MailItem)
REAL_FOLDERS = (INBOX, SENT, DRAFTS, TRASH, QUARANTINE)
ALL_FOLDERS = (INBOX, STARRED, SENT, DRAFTS, QUARANTINE, TRASH)


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(32), unique=True, nullable=False, index=True)
    display_name = db.Column(db.String(64), nullable=False)
    password_hash = db.Column(db.String(60), nullable=False)
    role = db.Column(db.String(10), nullable=False, default="user")
    theme = db.Column(db.String(5), nullable=False, default="dark")
    active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    @property
    def email(self) -> str:
        return f"{self.username}@{current_app.config['MAIL_DOMAIN']}"

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def is_active(self) -> bool:  # used by Flask-Login
        return self.active

    def set_password(self, password: str) -> None:
        # bcrypt: salted, adaptive cost factor (12 rounds ~ 250 ms)
        self.password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()

    def check_password(self, password: str) -> bool:
        return bcrypt.checkpw(password.encode(), self.password_hash.encode())


class Message(db.Model):
    """The content of a mail. Each participant gets their own MailItem pointing to it."""

    __tablename__ = "messages"

    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    to_addrs = db.Column(db.Text, nullable=False, default="")
    subject = db.Column(db.String(200), nullable=False, default="")
    body = db.Column(db.Text, nullable=False, default="")
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    sent_at = db.Column(db.DateTime, nullable=True)  # NULL = draft
    parent_id = db.Column(db.Integer, db.ForeignKey("messages.id"), nullable=True)

    # Filled by the phishing detector (Phase 2)
    risk_score = db.Column(db.Integer, nullable=False, default=0)
    risk_reasons = db.Column(db.Text, nullable=False, default="[]")

    sender = db.relationship("User", foreign_keys=[sender_id])
    attachments = db.relationship("Attachment", backref="message", cascade="all, delete-orphan")

    @property
    def reasons(self) -> list:
        try:
            return json.loads(self.risk_reasons or "[]")
        except ValueError:
            return []

    @property
    def recipients(self) -> list[str]:
        return [a.strip() for a in (self.to_addrs or "").split(",") if a.strip()]


class MailItem(db.Model):
    """A message as seen in ONE user's mailbox (folder + flags are per-user)."""

    __tablename__ = "mail_items"

    id = db.Column(db.Integer, primary_key=True)
    message_id = db.Column(db.Integer, db.ForeignKey("messages.id"), nullable=False, index=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    folder = db.Column(db.String(12), nullable=False, index=True)
    prev_folder = db.Column(db.String(12), nullable=True)
    is_read = db.Column(db.Boolean, nullable=False, default=False)
    is_starred = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    message = db.relationship("Message")
    owner = db.relationship("User")


class Attachment(db.Model):
    __tablename__ = "attachments"

    id = db.Column(db.Integer, primary_key=True)
    message_id = db.Column(db.Integer, db.ForeignKey("messages.id"), nullable=False, index=True)
    filename = db.Column(db.String(255), nullable=False)
    content_type = db.Column(db.String(100), nullable=False, default="application/octet-stream")
    size = db.Column(db.Integer, nullable=False, default=0)
    data = db.Column(db.LargeBinary, nullable=False)


class PhishReport(db.Model):
    __tablename__ = "phish_reports"
    __table_args__ = (db.UniqueConstraint("message_id", "reporter_id"),)

    id = db.Column(db.Integer, primary_key=True)
    message_id = db.Column(db.Integer, db.ForeignKey("messages.id"), nullable=False, index=True)
    reporter_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    message = db.relationship("Message")
    reporter = db.relationship("User")


class Campaign(db.Model):
    __tablename__ = "campaigns"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), nullable=False)
    template_key = db.Column(db.String(40), nullable=False)
    use_filter = db.Column(db.Boolean, nullable=False, default=False)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    targets = db.relationship("CampaignTarget", cascade="all, delete-orphan")


class CampaignTarget(db.Model):
    __tablename__ = "campaign_targets"

    id = db.Column(db.Integer, primary_key=True)
    campaign_id = db.Column(db.Integer, db.ForeignKey("campaigns.id"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    message_id = db.Column(db.Integer, db.ForeignKey("messages.id"), nullable=False)
    token = db.Column(db.String(43), unique=True, nullable=False)
    quarantined = db.Column(db.Boolean, nullable=False, default=False)
    clicked_at = db.Column(db.DateTime, nullable=True)


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    username = db.Column(db.String(32), nullable=True)
    action = db.Column(db.String(40), nullable=False, index=True)
    ip = db.Column(db.String(45), nullable=True)
    detail = db.Column(db.String(500), nullable=False, default="")
