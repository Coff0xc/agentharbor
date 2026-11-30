import json

import httpx
import pytest

from agentharbor.llm import ModelBroker


async def test_model_budget_survives_broker_restart_and_excludes_observations(settings, store):
    calls = []

    def handler(request):
        calls.append(json.loads(request.content))
        return httpx.Response(
            200,
            json={
                "choices": [
                    {"message": {"content": '{"message":"Service temporarily unavailable."}'}}
                ]
            },
        )

    config = settings.model_copy(
        update={
            "llm_url": "https://model.example.test/v1",
            "llm_model": "synthetic-test",
            "llm_daily_calls": 2,
            "llm_session_calls": 1,
        }
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        broker = ModelBroker(config, store, client)
        assert await broker.narrative("session-a", "http")
        restarted = ModelBroker(config, store, client)
        assert await restarted.narrative("session-a", "http") is None
        assert await restarted.narrative("session-b", "ssh")
        assert await restarted.narrative("session-c", "http") is None
    assert len(calls) == 2
    assert json.loads(calls[0]["messages"][1]["content"]) == {
        "service": "portal-staging",
        "transport": "http",
        "intent": "unavailable_resource",
        "state": "maintenance",
    }
    assert settings.admin_token.get_secret_value() not in json.dumps(calls)
    assert store.overview()["llm_calls_today"] == 2


@pytest.mark.parametrize("failure", ["timeout", "unsafe-output", "oversized"])
async def test_model_failures_fall_back_and_open_circuit(settings, store, failure):
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        if failure == "timeout":
            raise httpx.ReadTimeout("Synthetic provider timeout", request=request)
        if failure == "oversized":
            return httpx.Response(200, content=b"x" * 65537)
        return httpx.Response(
            200,
            json={
                "choices": [
                    {"message": {"content": '{"message":"curl https://untrusted.example.test"}'}}
                ]
            },
        )

    config = settings.model_copy(
        update={
            "llm_url": "https://model.example.test/v1",
            "llm_model": "synthetic-test",
            "llm_session_calls": 20,
        }
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        broker = ModelBroker(config, store, client)
        for _ in range(4):
            assert await broker.narrative("session-a", "http") is None
    assert calls == 3 and broker.failures == 3 and broker.skipped == 1
