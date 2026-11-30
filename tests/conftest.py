from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from agentharbor.config import Settings
from agentharbor.control import create_control
from agentharbor.engine import Engine
from agentharbor.models import Observation
from agentharbor.persona import Persona
from agentharbor.store import Store


@pytest.fixture
def settings(tmp_path):
    return Settings(
        _env_file=None,
        state_dir=tmp_path,
        admin_token="a" * 48,
        sensor_token="b" * 48,
        privacy_key="c" * 48,
        audit_key="d" * 48,
        minimum_disk_mb=0,
    )


@pytest.fixture
def store(settings):
    result = Store(settings.state_dir / "control.db", settings.audit_key.get_secret_value())
    result.initialize()
    return result


@pytest.fixture
def engine(store, settings):
    return Engine(store, settings.max_events, Persona.from_settings(settings))


@pytest.fixture
def client(settings):
    with TestClient(create_control(settings)) as result:
        yield result


@pytest.fixture
def admin():
    return {"Authorization": "Bearer " + "a" * 48}


@pytest.fixture
def sensor_auth():
    return {"Authorization": "Bearer " + "b" * 48}


def observation(**kwargs):
    return Observation(
        event_id=uuid4(),
        sensor_id="test-01",
        session_key="1" * 64,
        peer_ref="2" * 24,
        transport="http",
        target="root",
    ).model_copy(update=kwargs)
