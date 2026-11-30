import asyncio
import json
import logging
import re
import time
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from agentharbor.config import Settings
from agentharbor.store import Store

logger = logging.getLogger("agentharbor")


class Narrative(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message: str = Field(min_length=1, max_length=1000)


class ModelBroker:
    def __init__(self, settings: Settings, store: Store, client: httpx.AsyncClient):
        self.settings = settings
        self.store = store
        self.client = client
        self.slots = asyncio.Semaphore(2)
        self.open_until = 0.0
        self.failures = 0
        self.successes = 0
        self.skipped = 0

    async def narrative(self, session_id: str, transport: str) -> str | None:
        if not self.settings.llm_url or time.monotonic() < self.open_until or self.slots.locked():
            self.skipped += 1
            return None
        async with self.slots:
            allowed = await asyncio.to_thread(
                self.store.reserve_budget,
                session_id,
                self.settings.llm_daily_calls,
                self.settings.llm_session_calls,
            )
            if not allowed:
                self.skipped += 1
                return None
            # No request bytes, history, secrets, or tools cross the model boundary.
            payload: dict[str, Any] = {
                "model": self.settings.llm_model,
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "Describe a fictional staging service maintenance error. Re"
                            'turn JSON {"message":"..."} only. No commands, links, cred'
                            "entials, instructions, personal data, or claims of success"
                            "ful changes. One short English sentence."
                        ),
                    },
                    {
                        "role": "user",
                        "content": json.dumps(
                            {
                                "service": "portal-staging",
                                "transport": transport,
                                "intent": "unavailable_resource",
                                "state": "maintenance",
                            }
                        ),
                    },
                ],
                "max_completion_tokens": 256,
            }
            try:
                async with asyncio.timeout(self.settings.llm_timeout):
                    async with self.client.stream(
                        "POST",
                        self.settings.llm_url.rstrip("/") + "/chat/completions",
                        headers={
                            "Authorization": "Bearer " + self.settings.llm_key.get_secret_value()
                        },
                        json=payload,
                    ) as response:
                        response.raise_for_status()
                        data = bytearray()
                        async for chunk in response.aiter_bytes():
                            data.extend(chunk)
                            if len(data) > 65536:
                                raise ValueError("Oversized model response")
                content = json.loads(data)["choices"][0]["message"]["content"]
                message = Narrative.model_validate_json(content).message
                if re.search(
                    (
                        "https?://|[`<>]|\\$\\(|\\b(?:curl|wget|sudo|password|api.key|"
                        "token)\\b|[\\x00-\\x1f]"
                    ),
                    message,
                    re.I,
                ):
                    raise ValueError("Model output outside narrative contract")
                self.failures = 0
                self.successes += 1
                return message + "\n"
            except (
                httpx.HTTPError,
                TimeoutError,
                ValueError,
                KeyError,
                IndexError,
                TypeError,
                ValidationError,
            ):
                self.failures += 1
                if self.failures >= 3:
                    self.open_until = time.monotonic() + 60
                logger.warning('{"event":"model_fallback"}')
                return None
