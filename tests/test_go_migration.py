"""Exercise the Go release against retained Python 1.2 contracts and data."""

import asyncio
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import asyncssh
import httpx
import pytest
from fastapi.testclient import TestClient

from agentharbor.control import create_control
from agentharbor.delivery import Outbox
from agentharbor.evidence import TerminalCapture, capture, verify_report
from agentharbor.models import Observation
from agentharbor.store import Store

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def go_binary(tmp_path_factory):
    target = tmp_path_factory.mktemp("go-release") / (
        "agentharbor.exe" if os.name == "nt" else "agentharbor"
    )
    subprocess.run(  # noqa: S603 - repository-owned build target.
        [shutil.which("go"), "build", "-o", str(target), "./cmd/agentharbor"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        timeout=120,
    )
    return target


def environment(settings, **changes):
    values = {key: value for key, value in os.environ.items() if not key.startswith("TRAP_")}
    values.update(
        TRAP_STATE_DIR=str(settings.state_dir),
        TRAP_ADMIN_TOKEN=settings.admin_token.get_secret_value(),
        TRAP_SENSOR_TOKEN=settings.sensor_token.get_secret_value(),
        TRAP_PRIVACY_KEY=settings.privacy_key.get_secret_value(),
        TRAP_AUDIT_KEY=settings.audit_key.get_secret_value(),
        TRAP_MINIMUM_DISK_MB="0",
    )
    values.update(changes)
    return values


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def run(binary, directory, env, *args, check=True):
    return subprocess.run(  # noqa: S603 - repository binary and generated fixtures.
        [str(binary), *args],
        cwd=directory,
        env=env,
        check=check,
        capture_output=True,
        text=True,
        timeout=30,
    )


@contextmanager
def service(binary, directory, env, role, port):
    process = subprocess.Popen(  # noqa: S603 - isolated loopback service.
        [str(binary), "serve", role, "--host", "127.0.0.1", "--port", str(port)],
        cwd=directory,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        with httpx.Client(trust_env=False, timeout=1) as client:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise AssertionError(f"{role} exited with {process.returncode}")
                try:
                    if role == "terminal":
                        with socket.create_connection(("127.0.0.1", port), timeout=1) as conn:
                            if conn.recv(256).startswith(b"SSH-2.0-"):
                                break
                    elif client.get(f"http://127.0.0.1:{port}/readyz").status_code == 200:
                        break
                except (httpx.HTTPError, OSError):
                    pass
                time.sleep(0.1)
            else:
                raise AssertionError(f"{role} did not become ready")
        yield
    finally:
        process.terminate()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def enroll(client, headers, node_id="migrate-node"):
    response = client.post(
        "/api/v1/nodes",
        headers=headers,
        json={
            "id": node_id,
            "label": "Migration fixture",
            "control_url": "https://hub.example.test",
        },
    )
    assert response.status_code == 201
    return dict(
        line.split("=", 1)
        for line in response.json()["deployment_env"].splitlines()
        if line and not line.startswith("#")
    )


def observation(env, transport="http", terminal=None):
    event = Observation(
        event_id=uuid4(),
        sensor_id=env["TRAP_NODE_ID"] + "-" + transport,
        session_key="a" * 64,
        peer_ref="b" * 24,
        transport=transport,
        target="config" if transport == "http" else "pwd",
        method="GET" if transport == "http" else "SSH",
        respond=transport == "http",
    )
    event.evidence = capture(
        env["TRAP_EVIDENCE_KEY"],
        "192.0.2.51",
        transport,
        "synthetic migration",
        "pwd",
        event.event_id,
        event.sensor_id,
        terminal=terminal,
    )
    return event


def test_python_schema2_data_credentials_evidence_audit_and_rollback(
    go_binary,
    settings,
    tmp_path,
):
    headers = {"Authorization": "Bearer " + settings.admin_token.get_secret_value()}
    with TestClient(create_control(settings)) as old:
        node = enroll(old, headers)
        auth = {"Authorization": "Bearer " + node["TRAP_SENSOR_TOKEN"]}
        original = observation(node)
        reply = old.post(
            "/internal/v1/interact", headers=auth, json=original.model_dump(mode="json")
        )
        assert reply.status_code == 200
        session_id = reply.json()["session_id"]
        old_report = old.post(f"/api/v1/sessions/{session_id}/report", headers=headers).json()
        backup = tmp_path / "before-go.db"
        old.app.state.store.backup(backup)
        old_overview = old.get("/api/v1/overview", headers=headers).json()
    report_path = tmp_path / "python-report.json"
    report_path.write_text(json.dumps(old_report), encoding="utf-8")
    env = environment(settings)
    run(go_binary, tmp_path, env, "verify-report", str(report_path))
    run(go_binary, tmp_path, env, "verify-audit")
    with sqlite3.connect(settings.state_dir / "control.db") as db:
        # Go migrates to its current schema; tracks internal/store.SchemaVersion.
        assert db.execute("PRAGMA user_version").fetchone()[0] == 11
    port = free_port()
    with (
        service(go_binary, tmp_path, env, "control", port),
        httpx.Client(
            base_url=f"http://127.0.0.1:{port}",
            trust_env=False,
            timeout=10,
        ) as current,
    ):
        assert current.get("/internal/v1/policy", headers=auth).status_code == 200
        overview = current.get("/api/v1/overview", headers=headers).json()
        for field in ("counters", "states", "protocols", "timeline", "sensors"):
            assert overview[field] == old_overview[field]
        replay = current.post(
            "/internal/v1/interact", headers=auth, json=original.model_dump(mode="json")
        )
        assert replay.status_code == 200
        assert replay.json() == reply.json()
        record = TerminalCapture(
            channel_id="c" * 32,
            offset_ms=1,
            duration_ms=1,
            cwd="/root",
            stdin="pwd",
            stdout="/root\n",
            stderr="",
            exit_status=0,
        )
        second = observation(node, "ssh", record)
        received = current.post(
            "/internal/v1/interact", headers=auth, json=second.model_dump(mode="json")
        )
        assert received.status_code == 200
        ssh_id = received.json()["session_id"]
        report = current.post(f"/api/v1/sessions/{ssh_id}/report", headers=headers).json()
        assert verify_report(settings.audit_key.get_secret_value().encode(), report)
        assert report["payload"]["events"][0]["observation"]["terminal"]["stdin"] == "pwd"
        assert current.get("/api/v1/audit", headers=headers).json()["valid"]
        report_path.write_text(json.dumps(report), encoding="utf-8")
        run(go_binary, tmp_path, env, "verify-report", str(report_path))
        assert (
            current.post(
                "/api/v1/nodes/migrate-node/credentials",
                headers=headers,
                json={"expected_version": 1},
            ).status_code
            == 200
        )
        assert current.get("/internal/v1/policy", headers=auth).status_code == 401
    with pytest.raises(RuntimeError, match="Unsupported database schema"):
        Store(settings.state_dir / "control.db", settings.audit_key.get_secret_value()).initialize()
    rollback = tmp_path / "rollback"
    rollback.mkdir()
    with sqlite3.connect(backup) as source, sqlite3.connect(rollback / "control.db") as target:
        source.backup(target)
    rolled = settings.model_copy(update={"state_dir": rollback})
    with TestClient(create_control(rolled)) as old:
        assert old.get("/internal/v1/policy", headers=auth).status_code == 200
        assert old.get("/api/v1/audit", headers=headers).json()["valid"]
        assert old.post(f"/api/v1/sessions/{session_id}/report", headers=headers).status_code == 200


def test_go_terminal_delivers_python_outbox_to_python_center(
    go_binary,
    settings,
    tmp_path,
):
    headers = {"Authorization": "Bearer " + settings.admin_token.get_secret_value()}
    with TestClient(create_control(settings)) as old:
        node = enroll(old, headers)
        auth = {"Authorization": "Bearer " + node["TRAP_SENSOR_TOKEN"]}
        center_port, terminal_port = free_port(), free_port()
        center_env = environment(settings)
        center = subprocess.Popen(  # noqa: S603 - retained Python compatibility oracle.
            [
                str(Path(os.sys.executable)),
                "-m",
                "agentharbor",
                "serve",
                "control",
                "--host",
                "127.0.0.1",
                "--port",
                str(center_port),
            ],
            cwd=tmp_path,
            env=center_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            with httpx.Client(trust_env=False, timeout=1) as client:
                for _ in range(100):
                    try:
                        if client.get(f"http://127.0.0.1:{center_port}/healthz").status_code == 200:
                            break
                    except httpx.HTTPError:
                        pass
                    time.sleep(0.1)
                else:
                    pytest.fail("Python center did not start")
                state = tmp_path / "terminal"
                state.mkdir()
                queue = Outbox(state / "terminal-outbox.db", 100)
                queue.initialize()
                queued = observation(node, "ssh")
                queue.put(queued)
                node_env = environment(
                    settings,
                    **{
                        **{key: value for key, value in node.items() if key.startswith("TRAP_")},
                        "TRAP_STATE_DIR": str(state),
                        "TRAP_SENSOR_ID": "migrate-node-ssh",
                        "TRAP_CONTROL_URL": f"http://127.0.0.1:{center_port}",
                        "TRAP_SSH_LIFECYCLE": "false",
                    },
                )
                with service(go_binary, tmp_path, node_env, "terminal", terminal_port):
                    time.sleep(0.3)

                    async def visit():
                        async with asyncssh.connect(
                            "127.0.0.1",
                            terminal_port,
                            username="root",
                            password="synthetic-password",
                            known_hosts=None,
                            connect_timeout=5,
                        ) as connection:
                            assert (await connection.run("pwd", timeout=5)).exit_status == 0

                    asyncio.run(visit())
                    sessions = client.get(
                        f"http://127.0.0.1:{center_port}/api/v1/sessions", headers=headers
                    ).json()["items"]
                    assert sum(item["steps"] for item in sessions) >= 3
                    assert queue.pending() == 0
                    for session in sessions:
                        report = client.post(
                            f"http://127.0.0.1:{center_port}/api/v1/sessions/{session['id']}/report",
                            headers=headers,
                        ).json()
                        assert verify_report(settings.audit_key.get_secret_value().encode(), report)
                assert (
                    client.get(
                        f"http://127.0.0.1:{center_port}/internal/v1/policy", headers=auth
                    ).status_code
                    == 200
                )
        finally:
            center.terminate()
            try:
                center.wait(timeout=10)
            except subprocess.TimeoutExpired:
                center.kill()
                center.wait(timeout=5)
