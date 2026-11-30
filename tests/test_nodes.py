import json
from uuid import uuid4

import httpx
import pytest
from conftest import observation
from fastapi.testclient import TestClient
from pydantic import ValidationError

from agentharbor.config import Settings
from agentharbor.control import create_control
from agentharbor.evidence import capture, open_evidence
from agentharbor.nodes import NodeCreate
from agentharbor.persona import Persona
from agentharbor.sensor import SensorRuntime


def enroll(client, admin, node_id):
    response = client.post(
        "/api/v1/nodes",
        headers=admin,
        json={"id": node_id, "label": node_id, "control_url": "https://hub.example.test:9443"},
    )
    assert response.status_code == 201
    return dict(
        line.split("=", 1)
        for line in response.json()["deployment_env"].splitlines()
        if line and not line.startswith("#")
    )


def node_auth(env):
    return {"Authorization": "Bearer " + env["TRAP_SENSOR_TOKEN"]}


def sealed_observation(env, **changes):
    obs = observation(sensor_id=env["TRAP_NODE_ID"] + "-http", **changes)
    obs.evidence = capture(
        env["TRAP_EVIDENCE_KEY"],
        "192.0.2.51",
        "http",
        "GET /.env",
        "request",
        obs.event_id,
        obs.sensor_id,
    )
    return obs


def test_twenty_nodes_identity_capacity_and_metrics(client, admin, sensor_auth):
    for index in range(20):
        env = enroll(client, admin, f"edge-{index:02}")
        for protocol in ("http", "ssh"):
            assert (
                client.post(
                    "/internal/v1/heartbeat",
                    headers=node_auth(env),
                    json={"sensor_id": f"edge-{index:02}-{protocol}", "pending": index},
                ).status_code
                == 200
            )
    listing = client.get("/api/v1/nodes", headers=admin).json()
    assert len(listing["items"]) == 20
    assert all(item["online"] for item in listing["items"])
    assert listing["items"][-1]["pending"] == 38
    assert "TRAP_SENSOR_TOKEN" not in json.dumps(listing)
    assert "token_hash" not in json.dumps(listing)
    assert client.get("/api/v1/nodes", headers=sensor_auth).status_code == 401
    duplicate = client.post(
        "/api/v1/nodes",
        headers=admin,
        json={"id": "extra", "label": "extra", "control_url": "https://hub.example.test"},
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["detail"]["code"] == "node_capacity_reached"
    assert 'agentharbor_node_online{node="edge-19"} 1' in client.get("/metrics", headers=admin).text


def test_node_cannot_impersonate_other_node_transport_or_admin(client, admin, sensor_auth):
    a, b = enroll(client, admin, "node-a"), enroll(client, admin, "node-b")
    obs = sealed_observation(a)
    body = obs.model_dump(mode="json")
    assert client.post("/internal/v1/interact", headers=node_auth(a), json=body).status_code == 200
    for auth in (node_auth(b), sensor_auth):
        assert client.post("/internal/v1/interact", headers=auth, json=body).status_code == 403
        assert (
            client.post(
                "/internal/v1/heartbeat",
                headers=auth,
                json={"sensor_id": "node-a-http", "pending": 0},
            ).status_code
            == 403
        )
    assert (
        client.post(
            "/internal/v1/interact", headers=node_auth(a), json=body | {"transport": "ssh"}
        ).status_code
        == 403
    )
    assert client.get("/api/v1/sessions", headers=node_auth(a)).status_code == 401


def test_rotation_revocation_and_stale_versions_preserve_evidence(client, admin):
    env = enroll(client, admin, "node-a")
    response = client.post(
        "/internal/v1/interact",
        headers=node_auth(env),
        json=sealed_observation(env).model_dump(mode="json"),
    )
    sid = response.json()["session_id"]
    path = "/api/v1/nodes/node-a/credentials"
    rotated = client.post(path, headers=admin, json={"expected_version": 1}).json()
    assert client.get("/internal/v1/policy", headers=node_auth(env)).status_code == 401
    auth = {"Authorization": "Bearer " + rotated["sensor_token"]}
    assert client.get("/internal/v1/policy", headers=auth).status_code == 200
    assert client.delete(path + "?expected_version=1", headers=admin).status_code == 409
    assert client.delete(path + "?expected_version=2", headers=admin).status_code == 200
    assert client.get("/internal/v1/policy", headers=auth).status_code == 401
    evidence = client.post(f"/api/v1/sessions/{sid}/evidence", headers=admin).json()
    assert evidence["items"][0]["observation"]["peer_ip"] == "192.0.2.51"
    assert "sensor_token" not in client.get("/api/v1/audit", headers=admin).text


def test_distributed_mode_disables_shared_token(settings, admin, sensor_auth):
    strict = settings.model_copy(update={"allow_legacy_sensors": False})
    with TestClient(create_control(strict)) as control:
        assert control.get("/internal/v1/policy", headers=sensor_auth).status_code == 401
        env = enroll(control, admin, "strict-node")
        assert control.get("/internal/v1/policy", headers=node_auth(env)).status_code == 200


def test_per_node_persona_policy_and_filtering(client, admin):
    a, b = enroll(client, admin, "node-a"), enroll(client, admin, "node-b")
    replies = []
    for env in (a, b):
        reply = client.post(
            "/internal/v1/interact",
            headers=node_auth(env),
            json=sealed_observation(env, target="config").model_dump(mode="json"),
        )
        replies.append(reply.json())
    assert replies[0]["body"] != replies[1]["body"]
    pause = dict(
        expected_version=1,
        mode="paused",
        challenge_enabled=False,
        sample_percent=100,
        ttl_seconds=900,
    )
    assert client.put("/api/v1/nodes/node-a/policy", headers=admin, json=pause).status_code == 200
    assert client.get("/internal/v1/policy", headers=node_auth(a)).json()["mode"] == "paused"
    assert client.get("/internal/v1/policy", headers=node_auth(b)).json()["mode"] == "observe"
    assert (
        client.delete("/api/v1/nodes/node-a/policy?expected_version=2", headers=admin).status_code
        == 200
    )
    assert client.get("/internal/v1/policy", headers=node_auth(a)).json()["mode"] == "observe"
    sessions = client.get("/api/v1/sessions?node_id=node-a", headers=admin).json()["items"]
    assert len(sessions) == 1 and sessions[0]["sensor_id"] == "node-a-http"
    sensor_settings = Settings(
        _env_file=None,
        sensor_id="node-a-http",
        node_id="node-a",
        persona_seed=a["TRAP_PERSONA_SEED"],
    )
    assert Persona.from_settings(sensor_settings) == Persona.from_seed(a["TRAP_PERSONA_SEED"])


@pytest.mark.parametrize(
    "url",
    [
        "http://hub.example.test",
        "https://u:p@hub.test",
        "https://hub.test/a",
        "https://hub.test?token=secret",
        "https://hub.test\nINJECT=1",
        "https://hub.test:99999",
    ],
)
def test_registration_rejects_unsafe_urls(url):
    with pytest.raises(ValidationError):
        NodeCreate(id="node-a", label="Node A", control_url=url)


def test_evidence_authentication_source_correlation_and_no_plaintext_storage(client, admin):
    a, b = enroll(client, admin, "node-a"), enroll(client, admin, "node-b")
    sessions = []
    for env in (a, b):
        obs = sealed_observation(env)
        reply = client.post(
            "/internal/v1/interact", headers=node_auth(env), json=obs.model_dump(mode="json")
        )
        assert reply.status_code == 200
        sessions.append(reply.json()["session_id"])
    analysis = client.get(f"/api/v1/sessions/{sessions[0]}/analysis", headers=admin).json()
    assert analysis["related_sessions"][0]["id"] == sessions[1]
    assert "192.0.2.51" not in json.dumps(analysis)
    with client.app.state.store.connection() as db:
        assert "192.0.2.51" not in json.dumps(
            [tuple(row) for row in db.execute("SELECT * FROM event_evidence")]
        )
    copied = sealed_observation(a).model_copy(update={"event_id": uuid4()})
    assert (
        client.post(
            "/internal/v1/interact", headers=node_auth(a), json=copied.model_dump(mode="json")
        ).status_code
        == 400
    )
    wrong_key = sealed_observation(b).model_copy(update={"sensor_id": "node-a-http"})
    assert (
        client.post(
            "/internal/v1/interact", headers=node_auth(a), json=wrong_key.model_dump(mode="json")
        ).status_code
        == 400
    )
    assert (
        client.post(f"/api/v1/sessions/{sessions[0]}/evidence", headers=node_auth(a)).status_code
        == 401
    )
    assert client.post(f"/api/v1/sessions/{sessions[0]}/evidence", headers=admin).status_code == 200
    assert (
        client.get("/api/v1/audit", headers=admin).json()["items"][0]["action"]
        == "evidence_accessed"
    )


def test_alert_followup_lifecycle_and_scoped_containment(client, admin):
    a, b = enroll(client, admin, "node-a"), enroll(client, admin, "node-b")
    policy = dict(
        expected_version=1,
        mode="adaptive",
        challenge_enabled=True,
        sample_percent=100,
        ttl_seconds=900,
    )
    client.put("/api/v1/nodes/node-a/policy", headers=admin, json=policy)
    first = sealed_observation(a, target="root")
    client.post("/internal/v1/interact", headers=node_auth(a), json=first.model_dump(mode="json"))
    second = sealed_observation(a, event_id=uuid4(), target="debug")
    response = client.post(
        "/internal/v1/interact", headers=node_auth(a), json=second.model_dump(mode="json")
    ).json()
    canary = json.loads(response["body"])["diagnostic_check"].rsplit("/", 1)[1]
    third = sealed_observation(a, event_id=uuid4(), target="canary", canary=canary)
    for _ in range(2):
        assert (
            client.post(
                "/internal/v1/interact", headers=node_auth(a), json=third.model_dump(mode="json")
            ).status_code
            == 200
        )
    alerts = client.get("/api/v1/alerts", headers=admin).json()["items"]
    assert len(alerts) == 1 and alerts[0]["classification"] == "suspected_agent"
    alert = alerts[0]
    change = {"expected_version": alert["version"], "status": "acknowledged"}
    assert (
        client.patch(f"/api/v1/alerts/{alert['id']}", headers=admin, json=change).status_code == 200
    )
    assert (
        client.patch(f"/api/v1/alerts/{alert['id']}", headers=admin, json=change).status_code == 409
    )
    sid = response["session_id"]
    endpoint = f"/api/v1/sessions/{sid}/containment"
    assert client.post(endpoint, headers=admin, json={"ttl_seconds": 60}).status_code == 200
    assert len(client.get("/internal/v1/directives", headers=node_auth(a)).json()["items"]) == 1
    assert client.get("/internal/v1/directives", headers=node_auth(b)).json()["items"] == []
    assert client.delete(endpoint, headers=admin).status_code == 200
    assert client.get("/internal/v1/directives", headers=node_auth(a)).json()["items"] == []
    assert client.get("/api/v1/audit", headers=admin).json()["valid"]


async def test_http_delivery_outage_replay_and_local_containment(settings, tmp_path):
    sent = []
    online = False

    def handler(request):
        if not online:
            raise httpx.ConnectError("Control disconnected", request=request)
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"body": "ok"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as transport:
        runtime = SensorRuntime(settings, transport)
        runtime.outbox.initialize()
        obs = observation()
        assert (await runtime.deliver(obs)).status == 503
        assert runtime.outbox.pending() == 1
        online = True
        assert (await runtime.deliver(obs)).body == "ok"
        assert runtime.outbox.pending() == 0 and len(sent) == 1
        runtime.directives = [
            {"sensor_id": settings.sensor_id, "peer_ref": obs.peer_ref, "expires_at": 1e12}
        ]
        assert runtime.blocked(obs.peer_ref)
        runtime.directives[0]["expires_at"] = 0
        assert not runtime.blocked(obs.peer_ref)


def test_evidence_redaction_does_not_retain_form_body_or_login_credentials():
    from cryptography.fernet import Fernet

    key = Fernet.generate_key().decode()
    event_id = uuid4()
    sealed = capture(
        key,
        "2001:db8::1",
        "ssh",
        "curl https://user:pass@host.test password=abc",
        "full-input",
        event_id,
        "node-a-ssh",
    )
    evidence = open_evidence(key, sealed)
    assert "pass@" not in evidence["summary"] and "=abc" not in evidence["summary"]
    assert evidence["event_id"] == str(event_id)
