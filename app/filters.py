"""Jinja filters and template context."""
import re
from datetime import datetime

from flask_login import current_user
from markupsafe import Markup, escape
from sqlalchemy import func, select

from .extensions import db
from .models import MailItem

# Mail bodies are plain text. The only markup allowed is [text](http(s)://url).
# We escape FIRST, then linkify, so no user HTML can ever reach the page (stored XSS safe).
LINK_RE = re.compile(r"\[([^\]\n]{1,200})\]\((https?://[^\s)]{1,2000})\)")


def render_body(text: str, links: bool = True) -> Markup:
    escaped = str(escape(text or ""))

    def repl(m):
        label, url = m.group(1), m.group(2)
        if not links:  # quarantined: show the real destination as inert text
            return f"{label} ({url})"
        return f'<a href="{url}" target="_blank" rel="noopener noreferrer nofollow">{label}</a>'

    html = LINK_RE.sub(repl, escaped).replace("\n", "<br>")
    return Markup(html)  # nosec B704 - content was escaped above, only safe <a> tags added


def plain(text: str) -> str:
    """Snippet text: '[label](url)' -> 'label' (autoescaped by Jinja afterwards)."""
    return LINK_RE.sub(lambda m: m.group(1), text or "")


def short_date(dt: datetime) -> str:
    if not dt:
        return ""
    now = datetime.utcnow()
    if dt.date() == now.date():
        return dt.strftime("%H:%M")
    if dt.year == now.year:
        return dt.strftime("%d %b")
    return dt.strftime("%d/%m/%Y")


def risk_level(score: int) -> str:
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def register(app):
    app.jinja_env.filters["render_body"] = render_body
    app.jinja_env.filters["plain"] = plain
    app.jinja_env.filters["short_date"] = short_date
    app.jinja_env.filters["risk_level"] = risk_level

    @app.context_processor
    def inject_counts():
        if not current_user.is_authenticated:
            return {"unread": {}, "theme": "dark"}
        rows = db.session.execute(
            select(MailItem.folder, func.count())
            .where(MailItem.owner_id == current_user.id, MailItem.is_read.is_(False))
            .group_by(MailItem.folder)
        ).all()
        unread = {folder: n for folder, n in rows}
        unread["drafts"] = db.session.scalar(
            select(func.count()).where(MailItem.owner_id == current_user.id, MailItem.folder == "drafts")
        )
        return {"unread": unread, "theme": current_user.theme}
