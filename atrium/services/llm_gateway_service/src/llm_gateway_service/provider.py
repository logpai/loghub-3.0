from __future__ import annotations

import asyncio
from dataclasses import dataclass
import json
from typing import AsyncIterator

import httpx


@dataclass(frozen=True)
class ProviderResult:
    content: str
    input_tokens: int
    output_tokens: int
    finish_reason: str


class ModelProvider:
    def __init__(
        self,
        provider: str,
        base_url: str,
        api_key: str,
        model: str,
        timeout: float,
        client: httpx.AsyncClient,
    ):
        self.provider = provider
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self.client = client

    async def health(self) -> bool:
        if self.provider == "mock":
            return True
        path = "/api/tags" if self.provider == "ollama" else "/models"
        try:
            response = await self.client.get(
                self.base_url + path,
                headers=self._headers(),
                timeout=min(self.timeout, 5),
            )
            return 200 <= response.status_code < 300
        except httpx.HTTPError:
            return False

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}

    async def generate(self, messages: list[dict[str, str]], max_tokens: int) -> ProviderResult:
        if self.provider == "mock":
            source = messages[-1]["content"]
            await asyncio.sleep(0)
            return ProviderResult(
                content=f"Synthetic response for: {source[:120]}",
                input_tokens=sum(len(item["content"].split()) for item in messages),
                output_tokens=4 + len(source[:120].split()),
                finish_reason="stop",
            )
        if self.provider == "ollama":
            response = await self.client.post(
                self.base_url + "/api/chat",
                json={"model": self.model, "messages": messages, "stream": False, "options": {"num_predict": max_tokens, "temperature": 0}},
                timeout=self.timeout,
            )
            response.raise_for_status()
            body = response.json()
            return ProviderResult(
                content=str(body.get("message", {}).get("content", "")),
                input_tokens=int(body.get("prompt_eval_count", 0)),
                output_tokens=int(body.get("eval_count", 0)),
                finish_reason="stop" if body.get("done", True) else "incomplete",
            )
        response = await self.client.post(
            self.base_url + "/chat/completions",
            headers=self._headers(),
            json={"model": self.model, "messages": messages, "stream": False, "temperature": 0, "max_tokens": max_tokens},
            timeout=self.timeout,
        )
        response.raise_for_status()
        body = response.json()
        choice = body["choices"][0]
        usage = body.get("usage", {})
        return ProviderResult(
            content=str(choice["message"]["content"]),
            input_tokens=int(usage.get("prompt_tokens", 0)),
            output_tokens=int(usage.get("completion_tokens", 0)),
            finish_reason=str(choice.get("finish_reason", "stop")),
        )

    async def stream(self, messages: list[dict[str, str]], max_tokens: int) -> AsyncIterator[str]:
        result = await self.generate(messages, max_tokens)
        for word in result.content.split():
            yield "data: " + json.dumps({"delta": word + " "}) + "\n\n"
        yield 'data: {"finish_reason":"stop"}\n\n'
