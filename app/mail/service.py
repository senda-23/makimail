"""Mail business logic, kept out of the routes so it can be unit-tested and reused
(the phishing campaign simulator in Phase 2 sends through the same function)."""
import json

from flask import current_app
from sqlalchemy import select

from ..extensions import db
from ..metrics import MAILS_SENT, PHISHING_RULE_HITS, PHISHING_SCANS
from ..models import DRAFTS, INBOX, QUARANTINE, SENT, Attachment, MailItem, Message, User, utcnow
from ..phishing.detector import analyze as analyze_phishing
from ..security import audit

MAX_RECIPIENTS = 20


class MailError(ValueError):
    pass


def resolve_recipients(raw: str) -> list[User]:
    """Accept 'bob', 'bob@makimail.local', separated by commas/semicolons/spaces."""
    domain = current_app.config["MAIL_DOMAIN"]
    tokens = [t.strip().lower() for t in raw.replace(";", ",").replace(" ", ",").split(",") if t.strip()]
    if not tokens:
        raise MailError("Add at least one recipient.")
    if len(tokens) > MAX_RECIPIENTS:
        raise MailError(f"Maximum {MAX_RECIPIENTS} recipients.")
    users, unknown = [], []
    for t in dict.fromkeys(tokens):  # dedupe, keep order
        name, _, dom = t.partition("@")
        if dom and dom != domain:
            unknown.append(t)  # internal-only webmail: no external domains
            continue
        u = db.session.scalar(select(User).where(User.username == name, User.active.is_(True)))
        (users.append(u) if u else unknown.append(t))
    if unknown:
        raise MailError("Unknown recipient(s): " + ", ".join(unknown))
    return users


def save_attachments(message: Message, files) -> None:
    for f in files or []:
        if not f or not f.filename:
            continue
        data = f.read()
        name = f.filename.replace("/", "_").replace("\\", "_")[:255]
        message.attachments.append(
            Attachment(filename=name, content_type=(f.mimetype or "application/octet-stream")[:100], size=len(data), data=data)
        )


def save_draft(sender: User, to: str, subject: str, body: str, files=None, draft_item: MailItem | None = None,
               parent_id: int | None = None) -> MailItem:
    if draft_item is None:
        msg = Message(sender_id=sender.id, parent_id=parent_id)
        db.session.add(msg)
        draft_item = MailItem(message=msg, owner_id=sender.id, folder=DRAFTS, is_read=True)
        db.session.add(draft_item)
    msg = draft_item.message
    msg.to_addrs, msg.subject, msg.body = to.strip()[:2000], subject.strip()[:200], body
    save_attachments(msg, files)
    db.session.commit()
    return draft_item


def send_mail(sender: User, to: str, subject: str, body: str, files=None, draft_item: MailItem | None = None,
              parent_id: int | None = None, analyze=True) -> Message:
    recipients = resolve_recipients(to)
    if not subject.strip() and not body.strip():
        raise MailError("Empty message.")

    if draft_item is not None:
        msg = draft_item.message
        draft_item.folder = SENT
    else:
        msg = Message(sender_id=sender.id, parent_id=parent_id)
        db.session.add(msg)
        db.session.add(MailItem(message=msg, owner_id=sender.id, folder=SENT, is_read=True))

    msg.to_addrs = ", ".join(u.email for u in recipients)
    msg.subject, msg.body = subject.strip()[:200] or "(no subject)", body
    msg.sent_at = utcnow()
    save_attachments(msg, files)

    folder = INBOX
    if analyze:
        folder = _classify(msg, sender)

    for u in recipients:  # each recipient gets its own copy (own folder/read/star state)
        db.session.add(MailItem(message=msg, owner_id=u.id, folder=folder))
    db.session.commit()
    MAILS_SENT.inc()
    return msg


def _classify(msg: Message, sender: User) -> str:
    """Run the phishing detector, store its verdict and return the destination folder."""
    verdict = analyze_phishing(
        msg.subject, msg.body, sender_name=sender.display_name, sender_is_admin=sender.is_admin,
        attachments=[a.filename for a in msg.attachments], mail_domain=current_app.config["MAIL_DOMAIN"],
    )
    msg.risk_score, msg.risk_reasons = verdict.score, json.dumps(verdict.reasons)
    PHISHING_SCANS.labels(verdict.level).inc()
    for rule in verdict.rules:
        PHISHING_RULE_HITS.labels(rule).inc()
    if verdict.level != "high":
        return INBOX
    audit("phishing_quarantined", f"score={verdict.score} rules={','.join(verdict.rules)}", user=sender, commit=False)
    return QUARANTINE
