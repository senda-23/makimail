from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import func, select

from ..extensions import db
from ..models import AuditLog, Message, User
from ..security import admin_required, audit

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.route("/users")
@admin_required
def users():
    rows = db.session.execute(
        select(User, func.count(Message.id))
        .outerjoin(Message, (Message.sender_id == User.id) & Message.sent_at.is_not(None))
        .group_by(User.id)
        .order_by(User.created_at)
    ).all()
    return render_template("admin/users.html", rows=rows, folder="admin_users")


@bp.route("/users/<int:user_id>/<action>", methods=["POST"])
@admin_required
def user_action(user_id, action):
    user = db.session.get(User, user_id)
    if user is None:
        abort(404)
    if user.id == current_user.id:
        flash("You cannot change your own account here.", "error")
        return redirect(url_for(".users"))
    if action == "promote":
        user.role = "admin"
    elif action == "demote":
        user.role = "user"
    elif action == "disable":
        user.active = False
    elif action == "enable":
        user.active = True
    else:
        abort(400)
    audit(f"admin_user_{action}", f"target={user.username}", commit=False)
    db.session.commit()
    flash(f"{user.username}: {action} done.", "success")
    return redirect(url_for(".users"))


@bp.route("/audit")
@admin_required
def audit_log():
    action = request.args.get("action", "").strip()[:40]
    stmt = select(AuditLog).order_by(AuditLog.id.desc())
    if action:
        stmt = stmt.where(AuditLog.action == action)
    page = db.paginate(stmt, per_page=50, error_out=False)
    actions = db.session.scalars(select(AuditLog.action).distinct().order_by(AuditLog.action)).all()
    return render_template("admin/audit.html", page=page, actions=actions, current=action, folder="admin_audit")
