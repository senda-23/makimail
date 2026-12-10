import io

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, send_file, url_for
from flask_login import current_user, login_required
from sqlalchemy import func, or_, select, text

from ..extensions import db
from ..metrics import PHISHING_REPORTS, QUARANTINE_RELEASES
from ..models import (ALL_FOLDERS, DRAFTS, INBOX, QUARANTINE, SENT, STARRED, TRASH, Attachment, MailItem,
                      Message, PhishReport, User)
from ..security import audit
from .service import MailError, save_draft, send_mail

bp = Blueprint("mail", __name__, url_prefix="/mail")

ACTIONS = {"star", "unstar", "read", "unread", "trash", "restore", "delete", "release"}


def _get_item(item_id: int) -> MailItem:
    """Object-level authorization: a user can only ever load THEIR OWN mail items (prevents IDOR)."""
    item = db.session.scalar(select(MailItem).where(MailItem.id == item_id, MailItem.owner_id == current_user.id))
    if item is None:
        abort(404)  # 404 rather than 403: do not reveal that the id exists
    return item


def _int_or_404(value: str) -> int:
    if not (value.isascii() and value.isdigit() and len(value) <= 12):
        abort(404)
    return int(value)


def _list_query(folder: str | None, q: str | None):
    stmt = (
        select(MailItem)
        .join(Message, MailItem.message_id == Message.id)
        .join(User, Message.sender_id == User.id)
        .where(MailItem.owner_id == current_user.id)
    )
    if folder == STARRED:
        stmt = stmt.where(MailItem.is_starred.is_(True), MailItem.folder != TRASH)
    elif folder:
        stmt = stmt.where(MailItem.folder == folder)
    else:  # global search: everything except trash
        stmt = stmt.where(MailItem.folder != TRASH)
    if q:
        # ORM-built, parameterized LIKE; autoescape neutralizes % and _ wildcards
        stmt = stmt.where(
            or_(
                Message.subject.icontains(q, autoescape=True),
                Message.body.icontains(q, autoescape=True),
                Message.to_addrs.icontains(q, autoescape=True),
                User.username.icontains(q, autoescape=True),
                User.display_name.icontains(q, autoescape=True),
            )
        )
    return stmt.order_by(func.coalesce(Message.sent_at, Message.created_at).desc(), MailItem.id.desc())


@bp.route("/<name>")
@login_required
def folder(name):
    if name not in ALL_FOLDERS:
        abort(404)
    q = request.args.get("q", "").strip()[:100]
    page = db.paginate(_list_query(name, q), per_page=current_app.config["PAGE_SIZE"], error_out=False)
    return render_template("mail/list.html", folder=name, page=page, q=q)


@bp.route("/search")
@login_required
def search():
    q = request.args.get("q", "").strip()[:100]
    if not q:
        return redirect(url_for(".folder", name=INBOX))
    like = q.lower().replace("%", "\\%").replace("_", "\\_")
    sql = f"""SELECT mail_items.id FROM mail_items JOIN messages ON messages.id = mail_items.message_id
              WHERE mail_items.owner_id = {current_user.id} AND mail_items.folder != 'trash'
              AND (lower(messages.subject) LIKE '%{like}%' ESCAPE '\\'
                   OR lower(messages.body) LIKE '%{like}%' ESCAPE '\\')"""
    ids = db.session.execute(text(sql)).scalars().all()
    stmt = select(MailItem).where(MailItem.id.in_(ids)).order_by(MailItem.id.desc())
    page = db.paginate(stmt, per_page=current_app.config["PAGE_SIZE"], error_out=False)
    return render_template("mail/list.html", folder="search", page=page, q=q)


@bp.route("/item/<int:item_id>")
@login_required
def view(item_id):
    item = _get_item(item_id)
    if item.folder == DRAFTS:
        return redirect(url_for(".compose", draft=item.id))
    if not item.is_read:
        item.is_read = True
        db.session.commit()
    reported = db.session.scalar(select(PhishReport.id).where(
        PhishReport.message_id == item.message_id, PhishReport.reporter_id == current_user.id))
    return render_template("mail/view.html", item=item, msg=item.message, folder=item.folder, reported=reported)


@bp.route("/compose", methods=["GET", "POST"])
@login_required
def compose():
    draft_item = _get_item(_int_or_404(request.values["draft"])) if request.values.get("draft") else None
    if draft_item is not None and draft_item.folder != DRAFTS:
        abort(404)

    if request.method == "POST":
        to = request.form.get("to", "")
        subject = request.form.get("subject", "")
        body = request.form.get("body", "")[:50_000]
        parent_id = request.form.get("parent_id", type=int)
        files = request.files.getlist("attachments")
        if parent_id is not None and not db.session.scalar(
            select(MailItem.id).where(MailItem.message_id == parent_id, MailItem.owner_id == current_user.id)
        ):
            parent_id = None
        if request.form.get("action") == "save":
            item = save_draft(current_user, to, subject, body, files, draft_item, parent_id)
            flash("Draft saved.", "success")
            return redirect(url_for(".compose", draft=item.id))
        try:
            send_mail(current_user, to, subject, body, files, draft_item, parent_id)
        except MailError as e:
            db.session.rollback()
            flash(str(e), "error")
            return render_template("mail/compose.html", to=to, subject=subject, body=body,
                                   parent_id=parent_id, draft=draft_item, folder="compose"), 400
        audit("mail_sent", f"to={to[:200]}")
        flash("Message sent.", "success")
        return redirect(url_for(".folder", name=SENT))

    # GET: prefill for reply / reply-all / forward / draft
    to = subject = body = ""
    parent_id = None
    if draft_item:
        m = draft_item.message
        to, subject, body, parent_id = m.to_addrs, m.subject, m.body, m.parent_id
    elif request.args.get("reply") or request.args.get("forward"):
        src_id = request.args.get("reply") or request.args.get("forward")
        src = _get_item(_int_or_404(src_id)).message
        quoted = "\n".join("> " + line for line in src.body.splitlines())
        header = f"On {src.sent_at:%d %b %Y %H:%M}, {src.sender.display_name} <{src.sender.email}> wrote:"
        if request.args.get("reply"):
            to = src.sender.email
            if request.args.get("all"):
                others = [a for a in src.recipients if a != current_user.email]
                to = ", ".join(dict.fromkeys([to, *others]))
            subject = src.subject if src.subject.lower().startswith("re:") else f"Re: {src.subject}"
            body = f"\n\n{header}\n{quoted}"
            parent_id = src.id
        else:
            subject = src.subject if src.subject.lower().startswith("fwd:") else f"Fwd: {src.subject}"
            body = (f"\n\n---------- Forwarded message ----------\nFrom: {src.sender.display_name} "
                    f"<{src.sender.email}>\nTo: {src.to_addrs}\nSubject: {src.subject}\n\n{src.body}")
    else:
        to = request.args.get("to", "")[:200]
    return render_template("mail/compose.html", to=to, subject=subject, body=body,
                           parent_id=parent_id, draft=draft_item, folder="compose")


def _apply(item: MailItem, action: str) -> None:
    if action == "star":
        item.is_starred = True
    elif action == "unstar":
        item.is_starred = False
    elif action == "read":
        item.is_read = True
    elif action == "unread":
        item.is_read = False
    elif action == "trash" and item.folder != TRASH:
        item.prev_folder, item.folder = item.folder, TRASH
    elif action == "restore" and item.folder == TRASH:
        item.folder, item.prev_folder = item.prev_folder or INBOX, None
    elif action == "release" and item.folder == QUARANTINE:
        item.folder = INBOX
        QUARANTINE_RELEASES.inc()
        audit("quarantine_release", f"message={item.message_id}", commit=False)
    elif action == "delete" and item.folder == TRASH:
        db.session.delete(item)


@bp.route("/item/<int:item_id>/<action>", methods=["POST"])
@login_required
def item_action(item_id, action):
    if action not in ACTIONS:
        abort(400)
    item = _get_item(item_id)
    folder_before = item.folder
    _apply(item, action)
    db.session.commit()
    if request.headers.get("X-Requested-With") == "fetch":
        return {"ok": True}
    if action in ("star", "unstar") and request.form.get("from_view"):
        return redirect(url_for(".view", item_id=item_id))
    return redirect(url_for(".folder", name=folder_before))


@bp.route("/item/<int:item_id>/report", methods=["POST"])
@login_required
def report(item_id):
    item = _get_item(item_id)
    if item.message.sender_id == current_user.id or item.folder == DRAFTS:
        abort(400)
    already = db.session.scalar(select(PhishReport.id).where(
        PhishReport.message_id == item.message_id, PhishReport.reporter_id == current_user.id))
    if not already:
        db.session.add(PhishReport(message_id=item.message_id, reporter_id=current_user.id))
        PHISHING_REPORTS.inc()
        audit("phishing_reported", f"message={item.message_id}", commit=False)
    item.folder, item.prev_folder = QUARANTINE, None
    db.session.commit()
    flash("Thank you. The message was reported and moved to quarantine.", "success")
    return redirect(url_for(".folder", name=QUARANTINE))


@bp.route("/bulk", methods=["POST"])
@login_required
def bulk():
    action = request.form.get("action")
    back = request.form.get("folder", INBOX)
    if action not in ACTIONS:
        abort(400)
    ids = [int(i) for i in request.form.getlist("ids") if i.isdigit()][:200]
    if ids:
        items = db.session.scalars(
            select(MailItem).where(MailItem.id.in_(ids), MailItem.owner_id == current_user.id)
        ).all()
        for item in items:
            _apply(item, action)
        db.session.commit()
    if back not in ALL_FOLDERS:
        back = INBOX
    return redirect(url_for(".folder", name=back))


@bp.route("/attachment/<int:att_id>")
@login_required
def attachment(att_id):
    att = db.session.get(Attachment, att_id)
    if att is None:
        abort(404)
    owns = db.session.scalar(
        select(MailItem.id).where(MailItem.message_id == att.message_id, MailItem.owner_id == current_user.id)
    )
    if not owns:
        abort(404)
    # Always force download as opaque bytes: an uploaded .html/.svg can never render in our origin (XSS)
    return send_file(io.BytesIO(att.data), mimetype="application/octet-stream",
                     as_attachment=True, download_name=att.filename)
