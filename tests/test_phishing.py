import pytest

from app.extensions import db
from app.models import Campaign, CampaignTarget, MailItem, Message, PhishReport
from app.phishing.detector import analyze

from .conftest import login, send
from .test_mail import _items

PHISH = "URGENT: reset your password now [https://intranet.makimail.local](http://192.168.1.9/x)"


@pytest.mark.parametrize("body,rule", [
    ("[www.google.com](https://evil.example)", "link_mismatch"),
    ("https://maki-mai1.example/login", "lookalike_domain"),
    ("http://10.0.0.1/", "ip_host"),
    ("https://xn--pple-43d.com/", "punycode_host"),
    ("https://google.com@evil.example/", "userinfo_url"),
    ("https://bit.ly/abc", "shortener"),
    ("Veuillez vérifiez votre compte", "credential_request"),
    ("Ur​gent", "urgency"),
    ("Vous avez gagné", "lure"),
])
def test_each_rule(body, rule):
    assert rule in analyze("s", body).rules


def test_clean_message_and_legit_subdomain_score_zero():
    v = analyze("Lunch", "See [wiki.makimail.local](https://wiki.makimail.local/menu)", sender_name="Alice Martin")
    assert v.score == 0 and v.level == "low"


def test_attachment_impersonation_and_malformed_url():
    assert "risky_attachment" in analyze("s", "b", attachments=["invoice.pdf.exe"]).rules
    assert "sender_impersonation" in analyze("s", "b", sender_name="IT Support").rules
    assert "sender_impersonation" not in analyze("s", "b", sender_name="IT Support", sender_is_admin=True).rules
    analyze("s", "http://[ broken")  # must not raise


def test_high_risk_mail_is_quarantined_with_inert_links(client):
    login(client, "alice")
    send(client, "bob", subject="Alert", body=PHISH)
    sent = _items("alice", "sent")[0]
    assert b"High phishing risk" not in client.get(f"/mail/item/{sent.id}").data
    client.post("/logout")
    login(client, "bob")
    item = _items("bob", "quarantine")[0]
    assert item.message.risk_score >= 70
    for _ in range(2):  # still inert after trashing the message
        html = client.get(f"/mail/item/{item.id}").data
        assert b"High phishing risk" in html and b'href="http://192.168.1.9' not in html
        client.post(f"/mail/item/{item.id}/trash")


def test_report_moves_to_quarantine_once(client):
    login(client, "alice")
    send(client, "bob")
    own = _items("alice", "sent")[0]
    assert client.post(f"/mail/item/{own.id}/report").status_code == 400
    client.post("/logout")
    login(client, "bob")
    assert client.post(f"/mail/item/{own.id}/report").status_code == 404  # not Bob's item
    item = _items("bob", "inbox")[0]
    client.post(f"/mail/item/{item.id}/report")
    client.post(f"/mail/item/{item.id}/report")
    assert db.session.query(PhishReport).count() == 1
    assert db.session.get(MailItem, item.id).folder == "quarantine"


def test_security_center_is_admin_only(client):
    login(client, "alice")
    assert client.get("/admin/security").status_code == 403
    assert client.get("/admin/security/campaigns").status_code == 403
    assert client.post("/admin/security/campaigns", data={}).status_code == 403


def _launch(client, use_filter=False, template="password_reset"):
    login(client, "admin")
    data = {"name": "Demo", "template": template, "targets": [str(u) for u in (1, 2)]}
    if use_filter:
        data["use_filter"] = "on"
    assert client.post("/admin/security/campaigns", data=data).status_code == 302
    client.post("/logout")


def test_campaign_click_is_tracked_for_the_target_only(client):
    _launch(client)
    target = db.session.query(CampaignTarget).filter_by(user_id=2).one()  # bob
    assert db.session.get(Message, target.message_id).risk_score == 0 and not target.quarantined
    login(client, "alice")
    assert client.get(f"/sim/{target.token}").status_code == 404
    client.post("/logout")
    login(client, "bob")
    assert b"phishing simulation" in client.get(f"/sim/{target.token}").data
    assert db.session.get(CampaignTarget, target.id).clicked_at is not None
    client.post("/logout")
    login(client, "admin")
    assert b"1 (50%)" in client.get("/admin/security/campaigns").data
    assert client.get("/admin/security").status_code == 200


@pytest.mark.parametrize("template,quarantined", [("password_reset", True), ("shared_document", False)])
def test_campaign_through_detector(client, template, quarantined):
    _launch(client, use_filter=True, template=template)
    assert db.session.query(Campaign).one().use_filter
    assert [t.quarantined for t in db.session.query(CampaignTarget)] == [quarantined] * 2


def test_phishing_metrics_exported(client):
    login(client, "alice")
    send(client, "bob", body=PHISH)
    metrics = client.get("/metrics").data
    assert b'makimail_phishing_scans_total{verdict="high"}' in metrics
    assert b'makimail_phishing_rule_hits_total{rule="ip_host"}' in metrics


@pytest.mark.parametrize("query", ["reply=abc", "forward=-1", "draft=x"])
def test_malformed_ids_are_404(client, query):
    login(client, "alice")
    assert client.get(f"/mail/compose?{query}").status_code == 404
