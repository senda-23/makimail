from app.extensions import db
from app.models import MailItem, User

from .conftest import login, send


def _items(username, folder):
    uid = db.session.query(User).filter_by(username=username).one().id
    return db.session.query(MailItem).filter_by(owner_id=uid, folder=folder).all()


def test_send_creates_sent_and_inbox_copies(client):
    login(client, "alice")
    assert send(client, "bob").status_code == 302
    assert len(_items("alice", "sent")) == 1
    inbox = _items("bob", "inbox")
    assert len(inbox) == 1 and inbox[0].is_read is False


def test_unknown_or_external_recipient_rejected(client):
    login(client, "alice")
    assert send(client, "nobody").status_code == 400
    assert send(client, "bob@gmail.com").status_code == 400


def test_idor_cannot_read_someone_elses_mail(client):
    login(client, "alice")
    send(client, "bob", subject="private")
    bob_item = _items("bob", "inbox")[0]
    # alice tries to open bob's copy by guessing the id
    assert client.get(f"/mail/item/{bob_item.id}").status_code == 404
    assert client.post(f"/mail/item/{bob_item.id}/trash").status_code == 404


def test_read_marks_as_read_and_badge(client):
    login(client, "alice")
    send(client, "bob")
    client.post("/logout")
    login(client, "bob")
    page = client.get("/mail/inbox").data
    assert b'class="badge' in page
    item = _items("bob", "inbox")[0]
    client.get(f"/mail/item/{item.id}")
    assert db.session.get(MailItem, item.id).is_read is True


def test_body_is_escaped_no_stored_xss(client):
    login(client, "alice")
    send(client, "bob", body="<script>alert(1)</script> [click](javascript:alert(1))")
    client.post("/logout")
    login(client, "bob")
    item = _items("bob", "inbox")[0]
    html = client.get(f"/mail/item/{item.id}").data
    assert b"<script>alert(1)</script>" not in html
    assert b"&lt;script&gt;" in html
    assert b'href="javascript:' not in html


def test_safe_links_are_rendered(client):
    login(client, "alice")
    send(client, "bob", body="see [docs](https://example.com/a?b=1)")
    client.post("/logout")
    login(client, "bob")
    html = client.get(f"/mail/item/{_items('bob', 'inbox')[0].id}").data
    assert b'href="https://example.com/a?b=1"' in html and b'rel="noopener noreferrer nofollow"' in html


def test_trash_restore_delete(client):
    login(client, "alice")
    send(client, "bob")
    client.post("/logout")
    login(client, "bob")
    item = _items("bob", "inbox")[0]
    client.post(f"/mail/item/{item.id}/trash")
    assert _items("bob", "trash")
    client.post(f"/mail/item/{item.id}/restore")
    assert _items("bob", "inbox")
    client.post(f"/mail/item/{item.id}/trash")
    client.post(f"/mail/item/{item.id}/delete")
    assert db.session.get(MailItem, item.id) is None


def test_search_with_wildcards_is_literal(client):
    login(client, "alice")
    send(client, "bob", subject="Quarterly report")
    send(client, "bob", subject="Lunch")
    assert b"Quarterly report" in client.get("/mail/search?q=quarterly").data
    assert b"Lunch" not in client.get("/mail/search?q=quarterly").data
    # '%' must not act as a SQL wildcard
    assert b"Quarterly report" not in client.get("/mail/search?q=%25").data


def test_draft_then_send(client):
    login(client, "alice")
    r = client.post("/mail/compose", data={"to": "bob", "subject": "WIP", "body": "draft", "action": "save"})
    assert r.status_code == 302
    draft = _items("alice", "drafts")[0]
    client.post("/mail/compose", data={"draft": draft.id, "to": "bob", "subject": "WIP", "body": "final", "action": "send"})
    assert not _items("alice", "drafts")
    assert _items("bob", "inbox")[0].message.body == "final"


def test_reply_prefill(client):
    login(client, "alice")
    send(client, "bob", subject="Question")
    client.post("/logout")
    login(client, "bob")
    item = _items("bob", "inbox")[0]
    html = client.get(f"/mail/compose?reply={item.id}").data
    assert b"Re: Question" in html and b"alice@makimail.local" in html


def test_attachment_forced_download(client):
    import io

    login(client, "alice")
    client.post("/mail/compose", data={"to": "bob", "subject": "file", "body": "x", "action": "send",
                                       "attachments": (io.BytesIO(b"<h1>hi</h1>"), "page.html")},
                content_type="multipart/form-data")
    att = _items("alice", "sent")[0].message.attachments[0]
    r = client.get(f"/mail/attachment/{att.id}")
    assert r.status_code == 200
    assert r.mimetype == "application/octet-stream"
    assert "attachment" in r.headers["Content-Disposition"]
