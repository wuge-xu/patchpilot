"""Resilient async LLM router supporting DeepSeek, OpenAI, and OpenAI-compatible APIs."""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from dataclasses import dataclass
from typing import Any

from dotenv import load_dotenv
from openai import AsyncOpenAI

load_dotenv()


@dataclass
class LlmResponse:
    data: dict[str, Any]
    mode: str  # "live" | "fallback"
    provider: str
    latency_ms: int
    error: str | None = None


def resolve_llm_config(
    api_key_override: str | None = None,
    base_url_override: str | None = None,
    model_override: str | None = None,
) -> tuple[str, str, str]:
    api_key = (
        (api_key_override or "").strip()
        or os.getenv("LLM_API_KEY", "").strip()
        or os.getenv("DEEPSEEK_API_KEY", "").strip()
        or os.getenv("OPENAI_API_KEY", "").strip()
    )
    base_url = (
        (base_url_override or "").strip()
        or os.getenv("LLM_BASE_URL", "").strip()
        or os.getenv("DEEPSEEK_BASE_URL", "").strip()
        or "https://api.deepseek.com"
    )
    model = (
        (model_override or "").strip()
        or os.getenv("LLM_MODEL", "").strip()
        or os.getenv("DEEPSEEK_MODEL", "").strip()
        or "deepseek-chat"
    )
    return api_key, base_url, model


def _extract_json_block(raw: str) -> dict[str, Any]:
    raw = (raw or "").strip()
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        pass
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", raw, re.S)
    if m:
        return json.loads(m.group(1))
    start = raw.find("{")
    end = raw.rfind("}")
    if start != -1 and end > start:
        return json.loads(raw[start : end + 1])
    raise ValueError("No valid JSON object found in LLM response")


class ResilientLlmRouter:
    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        max_retries: int = 2,
    ) -> None:
        self.api_key, self.base_url, self.model = resolve_llm_config(api_key, base_url, model)
        self.max_retries = max_retries

    @property
    def provider_label(self) -> str:
        if not self.api_key:
            return "offline-deterministic"
        host = self.base_url.replace("https://", "").replace("http://", "").split("/")[0]
        return f"{host}/{self.model}"

    async def complete_json(
        self,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.15,
        max_tokens: int = 3500,
    ) -> LlmResponse:
        t0 = time.perf_counter()
        if not self.api_key:
            return LlmResponse(
                data={},
                mode="fallback",
                provider=self.provider_label,
                latency_ms=int((time.perf_counter() - t0) * 1000),
                error="No LLM API key configured",
            )

        client = AsyncOpenAI(api_key=self.api_key, base_url=self.base_url, timeout=60.0)
        last_err = ""
        for attempt in range(self.max_retries + 1):
            try:
                resp = await client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    response_format={"type": "json_object"},
                    temperature=temperature,
                    max_tokens=max_tokens,
                )
                content = resp.choices[0].message.content or "{}"
                parsed = _extract_json_block(content)
                return LlmResponse(
                    data=parsed,
                    mode="live",
                    provider=self.provider_label,
                    latency_ms=int((time.perf_counter() - t0) * 1000),
                )
            except Exception as exc:
                last_err = str(exc)
                if attempt < self.max_retries:
                    await asyncio.sleep(0.8 * (attempt + 1))

        return LlmResponse(
            data={},
            mode="fallback",
            provider=self.provider_label,
            latency_ms=int((time.perf_counter() - t0) * 1000),
            error=last_err,
        )
