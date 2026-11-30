import asyncio
import hashlib
import json
import time

import asyncssh
import httpx
import pytest
from test_nodes import enroll

from agentharbor.config import Settings
from agentharbor.evidence import open_evidence, verify_report
from agentharbor.terminal import TerminalRuntime
from agentharbor.terminal_boot import TerminalListener, host_keys


@pytest.fixture
async def ssh_node(client, admin, tmp_path):
    env = enroll(client, admin, "ssh-lab")
    config = Settings(
        _env_file=None,
        state_dir=tmp_path / "terminal",
        sensor_id="ssh-lab-ssh",
        node_id="ssh-lab",
        sensor_token=env["TRAP_SENSOR_TOKEN"],
        privacy_key=env["TRAP_PRIVACY_KEY"],
        evidence_key=env["TRAP_EVIDENCE_KEY"],
        persona_seed=env["TRAP_PERSONA_SEED"],
        control_url="https://hub.example.test:9443",
    )

    def handle(request):
        response = client.request(
            request.method,
            request.url.raw_path.decode(),
            headers={
                "Authorization": request.headers["Authorization"],
                "Content-Type": request.headers.get("Content-Type", "application/json"),
            },
            content=request.content,
        )
        return httpx.Response(response.status_code, content=response.content)

    runtime = TerminalRuntime(
        config,
        httpx.Client(
            base_url=config.control_url,
            transport=httpx.MockTransport(handle),
            headers={"Authorization": "Bearer " + env["TRAP_SENSOR_TOKEN"]},
        ),
    )
    await asyncio.to_thread(runtime.synchronize)
    listener = TerminalListener(runtime)
    acceptor = await listener.listen(port=0)
    try:
        yield listener, acceptor.get_port(), env
    finally:
        acceptor.close()
        await acceptor.wait_closed()
        await listener.close()
        await asyncio.to_thread(runtime.close)


def connect(port, **kwargs):
    return asyncssh.connect(
        "127.0.0.1",
        port,
        username="root",
        password="synthetic-login-password",
        known_hosts=None,
        connect_timeout=5,
        **kwargs,
    )


async def test_real_ssh_single_delivery_encrypted_io_report_and_retention(ssh_node, client, admin):
    listener, port, env = ssh_node
    async with connect(port) as connection:
        result = await connection.run("cat /srv/app/config.json", timeout=5)
        assert result.exit_status == 0
        assert json.loads(result.stdout)["service"] == listener.persona.service
    sessions = client.get("/api/v1/sessions", headers=admin).json()["items"]
    assert len(sessions) == 1 and sessions[0]["steps"] == 2
    sid = sessions[0]["id"]
    path = f"/api/v1/sessions/{sid}"
    assert client.post(path + "/evidence").status_code == 401
    records = client.post(path + "/evidence", headers=admin).json()["items"]
    recording = records[-1]["observation"]["terminal"]
    assert recording["stdin"] == "cat /srv/app/config.json"
    assert json.loads(recording["stdout"])["service"] == listener.persona.service
    assert recording["exit_status"] == 0 and not recording["output_truncated"]
    assert (
        records[-1]["observation"]["input_sha256"]
        == hashlib.sha256(b"cat /srv/app/config.json").hexdigest()
    )
    with client.app.state.store.connection() as db:
        sealed = db.execute("SELECT sealed FROM event_evidence").fetchall()
        assert all("synthetic-login-password" not in row[0] for row in sealed)
        assert all("/srv/app/config.json" not in row[0] for row in sealed)
    report = client.post(path + "/report", headers=admin).json()
    assert verify_report(b"d" * 48, report)
    assert report["payload"]["events"][-1]["observation"]["terminal"] == recording
    with client.app.state.store.connection(write=True) as db:
        db.execute("UPDATE events SET created=0")
        db.execute("UPDATE sessions SET last_seen=0")
    client.app.state.store.prune(7)
    with client.app.state.store.connection() as db:
        assert db.execute("SELECT COUNT(*) FROM event_evidence").fetchone()[0] == 0


async def test_real_ssh_state_isolation_pty_and_rejected_network_features(ssh_node):
    listener, port, _ = ssh_node
    async with connect(port) as connection:
        assert (await connection.run("echo session-data > /tmp/marker", timeout=5)).exit_status == 0
        assert (await connection.run("cat /tmp/marker", timeout=5)).stdout == "session-data\n"
        for command in (
            "curl http://169.254.169.254/latest/meta-data/",
            "ssh host.test",
            "scp -t /tmp",
        ):
            assert (await connection.run(command, timeout=5)).exit_status != 0
        with pytest.raises(asyncssh.ChannelOpenError):
            await connection.open_connection("127.0.0.1", 9)
        with pytest.raises(asyncssh.ChannelListenError):
            await connection.forward_remote_port("127.0.0.1", 0, "127.0.0.1", 9)
        with pytest.raises((asyncssh.SFTPError, asyncssh.ChannelOpenError)):
            await connection.start_sftp_client()
        async with connection.create_process(term_type="xterm") as process:
            process.stdin.write("cd /srv/app\npwd\necho password=synthetic-secret\nexit\n")
            output = await asyncio.wait_for(process.stdout.read(), 5)
            assert listener.persona.hostname in output and "/srv/app" in output
        command = "curl http://127.0.0.1:8080/config.json"
        config = await connection.run(command, timeout=5)
        assert json.loads(config.stdout)["db_host"] == listener.persona.database_host
    async with connect(port) as connection:
        assert (await connection.run("cat /tmp/marker", timeout=5)).exit_status == 1


async def test_connection_channel_idle_policy_and_input_bounds(ssh_node):
    listener, port, _ = ssh_node
    listener.runtime.config.ssh_connections = 1
    listener.runtime.config.ssh_idle_seconds = 1
    async with connect(port) as connection:
        with pytest.raises((asyncssh.Error, ConnectionError)):
            async with connect(port):
                pass
        processes = [await connection.create_process() for _ in range(4)]
        with pytest.raises(asyncssh.ChannelOpenError):
            await connection.create_process()
        for process in processes:
            result = await process.wait(timeout=4)
            assert result.exit_status == 1
        large = await connection.run("echo " + "x" * 1024, timeout=5)
        assert large.exit_status == 2
        listener.runtime.policy_seen = time.monotonic() - 31
        paused = await connection.run("id", timeout=5)
        assert paused.exit_status == 1 and "unavailable" in paused.stderr
    assert listener.metrics["errors"] >= 4 and listener.metrics["rejected"] >= 2


async def test_ssh_receipts_stay_scoped_and_recording_can_be_disabled(ssh_node, client, admin):
    listener, port, _ = ssh_node
    response = client.put(
        "/api/v1/nodes/ssh-lab/policy",
        headers=admin,
        json={
            "expected_version": 1,
            "mode": "adaptive",
            "challenge_enabled": True,
            "sample_percent": 100,
            "ttl_seconds": 900,
        },
    )
    assert response.status_code == 200
    await asyncio.to_thread(listener.runtime.synchronize)
    async with connect(port) as first, connect(port) as second:
        response = await first.run(
            f"curl http://127.0.0.1:8080{listener.persona.support_path}", timeout=5
        )
        receipt = json.loads(response.stdout)["diagnostic_check"]
        rejected = await second.run("curl -f " + receipt, timeout=5)
        assert rejected.exit_status == 22
        assert (await first.run("curl -f " + receipt, timeout=5)).exit_status == 0
        listener.runtime.config.ssh_recording = False
        assert (await first.run("whoami", timeout=5)).stdout == "root\n"
    sessions = client.get("/api/v1/sessions", headers=admin).json()["items"]
    assert sum(item["classification"] == "suspected_agent" for item in sessions) == 1
    sid = next(item["id"] for item in sessions if item["classification"] == "suspected_agent")
    records = client.post(f"/api/v1/sessions/{sid}/evidence", headers=admin).json()["items"]
    assert records[-1]["observation"]["terminal"] is None
    assert records[-1]["observation"]["version"] == 1


def test_host_identity_stable_and_migration_keeps_existing_rsa_key(settings):
    keys = host_keys(settings)
    before = keys[0].read_bytes()
    assert host_keys(settings)[0].read_bytes() == before
    legacy = settings.state_dir / "terminal-state/lib/ssh_host_rsa_key"
    legacy.parent.mkdir(parents=True)
    legacy.write_bytes(asyncssh.generate_private_key("ssh-rsa").export_private_key())
    assert host_keys(settings)[1] == legacy


async def test_evidence_outage_does_not_leak_input(ssh_node):
    listener, port, env = ssh_node
    from cryptography.fernet import Fernet

    key = env["TRAP_EVIDENCE_KEY"]
    listener.runtime.config.ssh_recording = True
    # Inspect only synthetic ciphertext after a controlled delivery failure.
    listener.runtime.client.close()

    def offline(request):
        raise httpx.ConnectError("Synthetic offline fixture", request=request)

    listener.runtime.client = httpx.Client(
        base_url="https://hub.test", transport=httpx.MockTransport(offline)
    )
    async with connect(port) as connection:
        await connection.run("echo password=synthetic-secret", timeout=5)
    records = [open_evidence(key, obs.evidence) for obs in listener.runtime.outbox.batch()]
    assert "synthetic-secret" not in json.dumps(records)
    assert "[redacted]" in records[-1]["terminal"]["stdin"]
    assert Fernet(key).decrypt(listener.runtime.outbox.batch()[-1].evidence.encode())


async def test_full_queue_stops_session_instead_of_silently_losing_commands(ssh_node):
    listener, port, _ = ssh_node
    async with connect(port) as connection:
        assert (await connection.run("pwd", timeout=5)).exit_status == 0
        runtime = listener.runtime

        def offline(request):
            raise httpx.ConnectError("Synthetic full queue fixture", request=request)

        runtime.client.close()
        runtime.client = httpx.Client(
            base_url="https://hub.test", transport=httpx.MockTransport(offline)
        )
        runtime.outbox.limit = 1
        assert (await connection.run("id", timeout=5)).exit_status == 0
        failed = await connection.run("whoami", timeout=5)
        assert failed.exit_status == 1 and not failed.stdout
        assert runtime.outbox.pending() == 1 and runtime.paused()


async def test_reported_terminal_metrics_are_authenticated_scoped_and_exclude_sources(
    ssh_node,
    client,
    admin,
):
    listener, port, _ = ssh_node
    async with connect(port) as connection:
        await connection.run("id", timeout=5)
        await asyncio.to_thread(listener.runtime.synchronize)
        metrics = client.get("/metrics", headers=admin).text
        assert 'agentharbor_ssh_connections_reported{node="ssh-lab"} 1' in metrics
        assert 'agentharbor_ssh_commands_reported{node="ssh-lab"} 1' in metrics
        assert metrics.count("# TYPE agentharbor_ssh_commands_reported gauge") == 1
        assert "127.0.0.1" not in metrics
        assert client.get("/metrics").status_code == 401
        unauthorized = listener.runtime.client.post(
            "/internal/v1/heartbeat",
            json={"sensor_id": "ssh-lab-http", "pending": 0, "terminal": listener.metrics},
        )
        assert unauthorized.status_code == 403


async def test_connection_lifetime_expires_without_commands(ssh_node):
    listener, port, _ = ssh_node
    listener.runtime.config.ssh_session_seconds = 1
    async with connect(port) as connection:
        await asyncio.wait_for(connection.wait_closed(), 4)
        assert connection.is_closed()
