import pytest

from app import create_app
from app.config import TestConfig
from app.extensions import db
from app.models import User

PASSWORD = "Sup3r-Secret-pw"  # nosec B105 - test fixture


@pytest.fixture
def app():
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        for name, role in [("alice", "user"), ("bob", "user"), ("admin", "admin")]:
            u = User(username=name, display_name=name.title(), role=role)
            u.set_password(PASSWORD)
            db.session.add(u)
        db.session.commit()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


def login(client, username, password=PASSWORD):
    return client.post("/login", data={"username": username, "password": password})


def send(client, to, subject="Hello", body="Hi there"):
    return client.post("/mail/compose", data={"to": to, "subject": subject, "body": body, "action": "send"})
