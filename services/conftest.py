import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import application


@pytest.fixture
def app():
    original = {
        "TESTING": application.config.get("TESTING"),
        "PROPAGATE_EXCEPTIONS": application.config.get("PROPAGATE_EXCEPTIONS"),
    }
    application.config.update(TESTING=False, PROPAGATE_EXCEPTIONS=False)
    try:
        yield application
    finally:
        application.config.update(original)


@pytest.fixture
def client(app):
    with app.test_client() as client:
        yield client


@pytest.fixture
def csrf_token(client):
    resp = client.get("/csrf", environ_base={"REMOTE_ADDR": "127.0.0.1"})
    assert resp.status_code == 200
    payload = resp.get_json()
    assert isinstance(payload.get("csrf"), str) and payload["csrf"]
    return payload["csrf"]
