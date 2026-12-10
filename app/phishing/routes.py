"""Security Center (admin) and the landing page of simulated phishing links."""
import secrets
from collections import Counter

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy import func, select

from ..extensions import db
from ..mail.service import send_mail
from ..metrics import CAMPAIGN_CLICKS, CAMPAIGN_MAILS
from ..models import Campaign, CampaignTarget, MailItem, Message, PhishReport, User, utcnow
from ..security import admin_required, audit
from .detector import QUARANTINE_THRESHOLD, WARNING_THRESHOLD
from .templates import TEMPLATES

bp = Blueprint("phishing", __name__)


def _count(*where) -> int:
    return db.session.scalar(select(func.count(Message.id)).where(Message.sent_at.is_not(None), *where))


def _campaign_rows() -> list[dict]:
    rows = []
    for c in db.session.scalars(select(Campaign).order_by(Campaign.id.desc()).limit(20)):
        reported = db.session.scalar(
            select(func.count(CampaignTarget.id))
            .join(PhishReport, (PhishReport.message_id == CampaignTarget.message_id)
                  & (PhishReport.reporter_id == CampaignTarget.user_id))
            .where(CampaignTarget.campaign_id == c.id)
        )
        rows.append({
            "campaign": c,
            "template": TEMPLATES.get(c.template_key, {}).get("name", c.template_key),
            "total": len(c.targets),
            "quarantined": sum(t.quarantined for t in c.targets),
            "clicked": sum(t.clicked_at is not None for t in c.targets),
            "reported": reported,
        })
    return rows


@bp.route("/admin/security")
@admin_required
def dashboard():
    stats = {
        "scanned": _count(),
        "quarantined": _count(Message.risk_score >= QUARANTINE_THRESHOLD),
        "suspicious": _count(Message.risk_score >= WARNING_THRESHOLD, Message.risk_score < QUARANTINE_THRESHOLD),
        "reports": db.session.scalar(select(func.count(PhishReport.id))),
    }
    flagged = db.session.scalars(
        select(Message).where(Message.sent_at.is_not(None), Message.risk_score >= WARNING_THRESHOLD)
        .order_by(Message.id.desc())
    ).all()
    rules = Counter(reason for m in flagged for reason in m.reasons).most_common()
    reports = db.session.scalars(select(PhishReport).order_by(PhishReport.id.desc()).limit(10)).all()
    return render_template("security/dashboard.html", stats=stats, rules=rules, flagged=flagged[:15],
                           reports=reports, folder="admin_security")


@bp.route("/admin/security/campaigns", methods=["GET", "POST"])
@admin_required
def campaigns():
    users = db.session.scalars(
        select(User).where(User.active.is_(True), User.id != current_user.id).order_by(User.username)
    ).all()
    if request.method == "POST":
        key = request.form.get("template")
        name = request.form.get("name", "").strip()[:80]
        chosen = {i for i in request.form.getlist("targets") if i.isdigit()}
        targets = [u for u in users if str(u.id) in chosen]
        if key not in TEMPLATES or not name or not targets:
            flash("Give a name, a scenario and at least one target.", "error")
        else:
            _launch(name, key, targets, use_filter=bool(request.form.get("use_filter")))
            flash(f"Campaign sent to {len(targets)} user(s).", "success")
            return redirect(url_for(".campaigns"))
    return render_template("security/campaigns.html", users=users, templates=TEMPLATES, rows=_campaign_rows(),
                           folder="admin_campaigns")


def _launch(name: str, key: str, targets: list[User], use_filter: bool) -> None:
    campaign = Campaign(name=name, template_key=key, created_by=current_user.id, use_filter=use_filter)
    db.session.add(campaign)
    db.session.commit()
    template = TEMPLATES[key]
    base = current_app.config.get("SIM_BASE_URL") or request.url_root
    for user in targets:  # one message per target so that every link is unique
        token = secrets.token_urlsafe(24)
        link = base.rstrip("/") + url_for(".landing", token=token)
        msg = send_mail(current_user, user.username, template["subject"], template["body"].format(link=link),
                        analyze=use_filter)
        item = db.session.scalar(select(MailItem).where(MailItem.message_id == msg.id, MailItem.owner_id == user.id,
                                                        MailItem.folder != "sent"))
        db.session.add(CampaignTarget(campaign_id=campaign.id, user_id=user.id, message_id=msg.id, token=token,
                                      quarantined=item.folder == "quarantine"))
        db.session.commit()
        CAMPAIGN_MAILS.inc()
    audit("campaign_launched", f"name={name} template={key} targets={len(targets)} filter={use_filter}")


@bp.route("/sim/<token>")
@login_required
def landing(token):
    """Awareness page. It records the click and never asks for any credential."""
    target = db.session.scalar(
        select(CampaignTarget).where(CampaignTarget.token == token, CampaignTarget.user_id == current_user.id)
    )
    if target is None:
        abort(404)
    if target.clicked_at is None:
        target.clicked_at = utcnow()
        audit("simulation_click", f"campaign={target.campaign_id}", commit=False)
        db.session.commit()
        CAMPAIGN_CLICKS.inc()
    return render_template("security/landing.html", msg=db.session.get(Message, target.message_id), folder="inbox")
