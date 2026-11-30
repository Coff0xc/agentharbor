import json
import time

import httpx
import pytest
from cryptography.fernet import Fernet

from agentharbor.evidence import TerminalCapture, open_evidence
from agentharbor.terminal import TerminalRuntime


def test_one_ssh_event_produces_one_durable_observation(settings):
    key = Fernet.generate_key().decode()
    config = settings.model_copy(update={"evidence_key": type(settings.evidence_key)(key)})

    def offline(request):
        raise httpx.ConnectError("Synthetic outage", request=request)

    runtime = TerminalRuntime(
        config, httpx.Client(base_url="http://hub.test", transport=httpx.MockTransport(offline))
    )
    try:
        recording = TerminalCapture(
            offset_ms=0,
            duration_ms=3,
            cwd="/root",
            stdin="id",
            stdout="uid=0(root)\n",
            stderr="",
            exit_status=0,
        )
        runtime.record(
            "synthetic-test-session",
            "192.0.2.20",
            "id",
            "id",
            terminal=recording,
        )
        assert runtime.outbox.pending() == 1
        assert runtime.outbox.batch()[0].target == "id"
        sealed = runtime.outbox.batch()[0].evidence
        assert "uid=0" not in sealed
        assert open_evidence(key, sealed)["terminal"]["stdout"] == "uid=0(root)\n"
        runtime.policy_seen = time.monotonic() - 31
        assert runtime.paused()
        runtime.policy_seen = time.monotonic()
        runtime.policy_mode = "observe"
        assert not runtime.paused()
        runtime.client.close()
        sent = []

        def online(request):
            sent.append(json.loads(request.content))
            return httpx.Response(200, json={"body": ""})

        runtime.client = httpx.Client(
            base_url="http://hub.test", transport=httpx.MockTransport(online)
        )
        queued = runtime.outbox.batch()[0]
        assert runtime.exchange(queued) is not None
        assert runtime.outbox.pending() == 0 and len(sent) == 1
    finally:
        runtime.close()


def test_recording_envelope_bounds_and_legacy_evidence_remain_readable():
    from uuid import uuid4

    from agentharbor.evidence import capture
    from agentharbor.models import Observation

    key = Fernet.generate_key().decode()
    event_id = uuid4()
    record = TerminalCapture(
        offset_ms=0,
        duration_ms=0,
        cwd="/root",
        stdin="\\" * 1024,
        stdout="\\" * 2048,
        stderr="",
        exit_status=0,
    )
    sealed = capture(
        key, "192.0.2.20", "ssh", record.stdin, record.stdin, event_id, "test-ssh", terminal=record
    )
    obs = Observation(
        event_id=event_id,
        sensor_id="test-ssh",
        session_key="1" * 64,
        peer_ref="2" * 24,
        transport="ssh",
        target="unknown",
        evidence=sealed,
    )
    assert len(sealed) <= 14336 and len(obs.model_dump_json().encode()) <= 16384
    assert open_evidence(key, sealed)["version"] == 2
    legacy = capture(key, "192.0.2.20", "ssh", "id", "id", event_id, "test-ssh")
    assert open_evidence(key, legacy)["terminal"] is None
    with pytest.raises(ValueError, match="requires SSH"):
        capture(key, "192.0.2.20", "http", "id", "id", event_id, "test-ssh", terminal=record)
