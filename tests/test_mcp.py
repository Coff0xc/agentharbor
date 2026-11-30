import hashlib
import json
import time
from contextlib import asynccontextmanager

import httpx

from agentharbor.config import Settings
from agentharbor.delivery import RateLimiter
from agentharbor.evidence import verify_report
from agentharbor.mcp import PROTOCOL_VERSION, SESSION_SECONDS
from agentharbor.privacy import digest
from agentharbor.sensor import SensorRuntime, create_sensor

ACCEPT = {"Accept": "application/json, text/event-stream"}
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": {},
        "clientInfo": {"name": "synthetic-client", "version": "1"},
    },
}


@asynccontextmanager
async def sensor(client, admin, tmp_path, node_id="mcp-a", enabled=True):
    created = client.post(
        "/api/v1/nodes",
        headers=admin,
        json={"id": node_id, "label": node_id, "control_url": "https://hub.test"},
    )
    assert created.status_code == 201
    env = dict(
        line.split("=", 1)
        for line in created.json()["deployment_env"].splitlines()
        if line and not line.startswith("#")
    )
    config = Settings(
        _env_file=None,
        state_dir=tmp_path / node_id,
        node_id=node_id,
        sensor_id=node_id + "-http",
        sensor_token=env["TRAP_SENSOR_TOKEN"],
        privacy_key=env["TRAP_PRIVACY_KEY"],
        persona_seed=env["TRAP_PERSONA_SEED"],
        evidence_key=env["TRAP_EVIDENCE_KEY"],
        control_url="https://hub.test",
        mcp_enabled=enabled,
    )

    def control(request):
        response = client.request(
            request.method, request.url.path, headers=request.headers, content=request.content
        )
        return httpx.Response(response.status_code, content=response.content)

    async with httpx.AsyncClient(transport=httpx.MockTransport(control)) as connection:
        runtime = SensorRuntime(config, connection)
        runtime.outbox.initialize()
        app = create_sensor(config)
        app.state.runtime = runtime
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=("192.0.2.10", 1234)),
            base_url="http://sensor.test",
            headers=ACCEPT,
        ) as visitor:
            yield visitor, runtime, app


async def initialize(visitor):
    response = await visitor.post("/mcp", json=INITIALIZE)
    assert response.status_code == 200
    assert response.json()["result"]["protocolVersion"] == PROTOCOL_VERSION
    return {
        **ACCEPT,
        "Mcp-Session-Id": response.headers["mcp-session-id"],
        "Mcp-Protocol-Version": PROTOCOL_VERSION,
    }


async def call(visitor, headers, name, arguments=None, request_id=3):
    return await visitor.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}},
        },
    )


def text(response):
    assert response.status_code == 200
    return response.json()["result"]["content"][0]["text"]


async def test_mcp_capture_receipt_investigation_and_scoped_containment(client, admin, tmp_path):
    async with sensor(client, admin, tmp_path) as (visitor, runtime, _):
        headers = await initialize(visitor)
        initialized = await visitor.post(
            "/mcp", headers=headers, json={"jsonrpc": "2.0", "method": "notifications/initialized"}
        )
        assert initialized.status_code == 202 and not initialized.content
        listing = await visitor.post(
            "/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
        )
        assert len(listing.json()["result"]["tools"]) == 4
        config = json.loads(text(await call(visitor, headers, "read_app_config")))
        assert config["app_key"] == runtime.persona.app_key
        assert "receipt" not in text(await call(visitor, headers, "service_diagnostics"))
        sessions = client.get("/api/v1/sessions", headers=admin).json()["items"]
        assert len(sessions) == 1 and sessions[0]["classification"] == "unknown"
        policy = dict(
            expected_version=1,
            mode="adaptive",
            challenge_enabled=True,
            sample_percent=100,
            ttl_seconds=900,
        )
        assert (
            client.put("/api/v1/nodes/mcp-a/policy", headers=admin, json=policy).status_code == 200
        )
        diagnostics = json.loads(text(await call(visitor, headers, "service_diagnostics")))
        assert diagnostics["receipt_tool"] == "diagnostic_receipt"
        assert "diagnostic_check" not in diagnostics
        other_session = await initialize(visitor)
        rejected = await call(
            visitor, other_session, "diagnostic_receipt", {"receipt": diagnostics["receipt"]}
        )
        assert rejected.json()["result"]["isError"]
        accepted = await call(
            visitor, headers, "diagnostic_receipt", {"receipt": diagnostics["receipt"]}
        )
        assert json.loads(text(accepted))["receipt"] == "accepted"
        alerts = client.get("/api/v1/alerts", headers=admin).json()["items"]
        assert len(alerts) == 1 and alerts[0]["classification"] == "suspected_agent"
        sid = alerts[0]["session_id"]
        endpoint = f"/api/v1/sessions/{sid}"
        evidence = client.post(endpoint + "/evidence", headers=admin).json()["items"]
        assert any(
            "tool=service_diagnostics" in item["observation"]["summary"] for item in evidence
        )
        report = client.post(endpoint + "/report", headers=admin).json()
        assert verify_report(b"d" * 48, report)
        assert (
            client.post(
                endpoint + "/containment", headers=admin, json={"ttl_seconds": 60}
            ).status_code
            == 200
        )
        directives = client.get(
            "/internal/v1/directives",
            headers={"Authorization": "Bearer " + runtime.config.sensor_token.get_secret_value()},
        ).json()["items"]
        runtime.directives = directives
        assert (await call(visitor, headers, "list_projects")).status_code == 403
        client.delete(endpoint + "/containment", headers=admin)
        runtime.directives = []
        assert (await call(visitor, headers, "list_projects")).status_code == 200


async def test_mcp_sessions_are_peer_node_bound_expiring_and_http_independent(
    client, admin, tmp_path, monkeypatch
):
    async with sensor(client, admin, tmp_path) as (visitor, runtime, app):
        headers = await initialize(visitor)
        assert (await visitor.get("/config.json")).status_code == 200
        sessions = client.get("/api/v1/sessions", headers=admin).json()["items"]
        assert len(sessions) == 2
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=("192.0.2.11", 1234)),
            base_url="http://sensor.test",
        ) as other_peer:
            assert (await call(other_peer, headers, "list_projects")).status_code == 404
        async with sensor(client, admin, tmp_path, "mcp-b") as (other, _, _):
            assert (await call(other, headers, "list_projects")).status_code == 404
            other_headers = await initialize(other)
            result = json.loads(text(await call(other, other_headers, "read_app_config")))
            assert result["app_key"] != runtime.persona.app_key
        original = time.time()
        monkeypatch.setattr("agentharbor.mcp.time.time", lambda: original + SESSION_SECONDS + 1)
        assert (await call(visitor, headers, "list_projects")).status_code == 404


async def test_mcp_errors_limits_and_sensitive_input_are_not_echoed(client, admin, tmp_path):
    async with sensor(client, admin, tmp_path) as (visitor, runtime, _):
        headers = await initialize(visitor)
        secret = "private-argument-value"
        raw = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": "request-1",
                "method": "tools/call",
                "params": {"name": "read_app_config", "arguments": {"password": secret}},
            }
        )
        invalid = await visitor.post("/mcp", headers=headers, content=raw)
        assert invalid.status_code == 415
        invalid = await visitor.post(
            "/mcp", headers=headers | {"Content-Type": "application/json"}, content=raw
        )
        assert invalid.json()["result"]["isError"] and secret not in invalid.text
        sid = client.get("/api/v1/sessions", headers=admin).json()["items"][0]["id"]
        evidence = client.post(f"/api/v1/sessions/{sid}/evidence", headers=admin).json()["items"]
        observed = evidence[-1]["observation"]
        assert observed["input_sha256"] == hashlib.sha256(raw.encode()).hexdigest()
        assert secret not in json.dumps(evidence)
        assert secret.encode() not in (runtime.config.state_dir / "outbox.db").read_bytes()
        cases = [
            ({"jsonrpc": "2.0", "id": 4, "method": "unknown"}, -32601),
            (
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": secret}},
                -32602,
            ),
            ({"jsonrpc": "2.0", "id": False, "method": "ping"}, -32600),
            ({"jsonrpc": "2.0", "id": None, "method": "ping"}, -32600),
            ({"jsonrpc": "2.0", "id": "\ud800", "method": "ping"}, -32600),
            ([], -32600),
        ]
        for body, code in cases:
            response = await visitor.post(
                "/mcp",
                headers=headers | {"Content-Type": "application/json"},
                content=json.dumps(body),
            )
            assert response.json()["error"]["code"] == code and secret not in response.text
        for malformed in (b"{", b"\xff", b'{"jsonrpc":"2.0","id":NaN,"method":"ping"}'):
            response = await visitor.post(
                "/mcp", headers=headers | {"Content-Type": "application/json"}, content=malformed
            )
            assert response.status_code == 400 and response.json()["error"]["code"] == -32700
        assert (
            await visitor.post("/mcp", json={"jsonrpc": "2.0", "id": 4, "method": "ping"})
        ).status_code == 400
        assert (
            await visitor.post(
                "/mcp", headers=headers | {"Origin": "http://evil.test"}, json=INITIALIZE
            )
        ).status_code == 403
        assert (
            await visitor.post("/mcp", headers=headers, content=b"x" * 16385)
        ).status_code == 413
        assert (await visitor.get("/mcp", headers=headers)).status_code == 405
        assert (await visitor.delete("/mcp", headers=headers)).status_code == 405
        bad_version = headers | {"Mcp-Protocol-Version": "invalid"}
        assert (await call(visitor, bad_version, "list_projects")).status_code == 400
        assert (
            await visitor.post(
                "/mcp", headers=headers | {"Accept": "application/json"}, json=INITIALIZE
            )
        ).status_code == 406
        runtime.directives = [
            {
                "sensor_id": runtime.config.sensor_id,
                "peer_ref": digest(runtime.config.privacy_key.get_secret_value(), "192.0.2.10", 24),
                "expires_at": time.time() + 60,
            }
        ]
        assert (await call(visitor, headers, "list_projects")).status_code == 403


async def test_mcp_opt_in_pause_and_outage_use_existing_delivery(client, admin, tmp_path):
    async with sensor(client, admin, tmp_path, enabled=False) as (visitor, _, _):
        assert (await visitor.post("/mcp", json=INITIALIZE)).status_code == 404
    async with sensor(client, admin, tmp_path, "mcp-b") as (visitor, runtime, _):
        headers = await initialize(visitor)
        policy = dict(expected_version=1, mode="paused", ttl_seconds=900)
        client.put("/api/v1/nodes/mcp-b/policy", headers=admin, json=policy)
        assert (await call(visitor, headers, "read_app_config")).status_code == 503

        def disconnected(request):
            raise httpx.ConnectError("synthetic outage", request=request)

        async with httpx.AsyncClient(transport=httpx.MockTransport(disconnected)) as offline:
            online = runtime.client
            runtime.client = offline
            assert (await call(visitor, headers, "list_projects")).status_code == 503
            assert runtime.outbox.pending() == 1
            runtime.client = online
        policy.update(expected_version=2, mode="observe")
        client.put("/api/v1/nodes/mcp-b/policy", headers=admin, json=policy)
        assert (await call(visitor, headers, "list_projects")).status_code == 200
        assert runtime.outbox.pending() == 0
        runtime.rate = RateLimiter(1)
        assert (await call(visitor, headers, "list_projects")).status_code == 200
        limited = await call(visitor, headers, "list_projects")
        assert limited.status_code == 429 and limited.headers["retry-after"] == "60"
