from uuid import uuid4

import pytest
from conftest import observation


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/overview",
        "/api/v1/sessions",
        "/api/v1/policy",
        "/api/v1/audit",
        "/api/v1/events/export",
        "/metrics",
    ],
)
def test_admin_endpoints_reject_missing_or_sensor_token(client, sensor_auth, path):
    assert client.get(path).status_code == 401
    assert client.get(path, headers=sensor_auth).status_code == 401


def test_ingest_is_separate_contract_and_redacts_invalid_inputs(client, admin, sensor_auth):
    body = observation().model_dump(mode="json")
    assert client.post("/internal/v1/interact", headers=admin, json=body).status_code == 401
    response = client.post("/internal/v1/interact", headers=sensor_auth, json=body)
    assert response.status_code == 200
    session_id = response.json()["session_id"]
    detail = client.get("/api/v1/sessions/" + session_id, headers=admin).json()
    assert detail["steps"] == 1
    invalid = client.post(
        "/internal/v1/interact", headers=sensor_auth, json=body | {"password": "private-do-not-log"}
    )
    assert invalid.status_code == 422
    assert "private-do-not-log" not in invalid.text
    assert client.get("/internal/v1/policy", headers=admin).status_code == 401
    assert client.get("/internal/v1/policy", headers=sensor_auth).status_code == 200


def test_ui_policy_export_and_metrics_are_real(client, admin, sensor_auth):
    assert client.get("/").status_code == 200
    assert "script-src 'self'" in client.get("/").headers["Content-Security-Policy"]
    assert client.get("/assets/app.js").status_code == 200
    assert client.get("/readyz").status_code == 200
    policy = dict(
        expected_version=1,
        mode="adaptive",
        challenge_enabled=True,
        sample_percent=25,
        ttl_seconds=900,
    )
    assert client.put("/api/v1/policy", headers=admin, json=policy).status_code == 200
    assert client.put("/api/v1/policy", headers=admin, json=policy).status_code == 409
    reply = client.post(
        "/internal/v1/interact", headers=sensor_auth, json=observation().model_dump(mode="json")
    )
    assert reply.status_code == 200
    exported = client.get("/api/v1/events/export", headers=admin)
    assert exported.headers["content-type"].startswith("application/x-ndjson")
    assert '"transport":"http"' in exported.text
    assert "session_key" not in exported.text
    assert client.get("/api/v1/audit", headers=admin).json()["valid"]
    assert "agentharbor_interactions_retained 1" in client.get("/metrics", headers=admin).text
    assert client.get("/api/v1/sessions/" + str(uuid4()), headers=admin).status_code == 404


def test_body_and_parameter_limits(client, admin, sensor_auth):
    response = client.post("/internal/v1/interact", headers=sensor_auth, content=b"x" * 17000)
    assert response.status_code == 413
    assert client.get("/api/v1/sessions?limit=201", headers=admin).status_code == 422
    assert (
        client.get("/api/v1/sessions?classification=confirmed_ai", headers=admin).status_code == 422
    )
