"""Schema-validated LLM client wrapper with retry and deterministic seed support."""

from __future__ import annotations

import json
import random
import time
from typing import Any, TypeVar

from pydantic import BaseModel, ValidationError

from .json_tools import extract_json

T = TypeVar("T", bound=BaseModel)


class SchemaLLMClient:
    """Wraps any provider client from :mod:`generator.shared.llm` with Pydantic validation."""

    def __init__(
        self,
        provider: str = "ollama",
        model: str = "",
        *,
        base_url: str = "",
        api_key: str = "",
        timeout: int = 300,
        max_retries: int = 3,
        max_output_tokens: int = 8192,
        seed: int | None = None,
        client: Any = None,
    ):
        from .llm import DEFAULT_MODELS, create_llm_client, normalize_provider

        self.provider = normalize_provider(provider)
        self.model = model or DEFAULT_MODELS.get(self.provider, "llama3.2:3b")
        self.max_retries = max_retries
        self.seed = seed
        self._client = client or create_llm_client(
            provider=self.provider,
            base_url=base_url,
            api_key=api_key,
            timeout=timeout,
            max_retries=max_retries,
            max_output_tokens=max_output_tokens,
        )

    def generate_raw(
        self,
        prompt: str,
        *,
        model: str = "",
        temperature: float = 0.3,
    ) -> str:
        from .llm import _generate_with_retry

        target_model = model or self.model
        effective_prompt = prompt
        if self.seed is not None:
            effective_prompt = f"{prompt.rstrip()}\n\n<!-- generation_seed={self.seed} -->"
        return _generate_with_retry(
            self._client,
            effective_prompt,
            target_model,
            temperature=temperature,
            max_retries=self.max_retries,
        )

    def generate_structured(
        self,
        prompt: str,
        schema_cls: type[T],
        *,
        model: str = "",
        temperature: float = 0.3,
    ) -> T:
        """Generate JSON from the LLM and validate it against ``schema_cls``."""
        last_error: Exception | None = None
        current_prompt = prompt

        for attempt in range(1, self.max_retries + 1):
            try:
                raw = self.generate_raw(
                    current_prompt,
                    model=model,
                    temperature=temperature,
                )
                parsed = extract_json(raw)
                return schema_cls.model_validate(parsed)
            except (ValueError, json.JSONDecodeError, ValidationError) as exc:
                last_error = exc
                if attempt < self.max_retries:
                    current_prompt = (
                        f"{prompt}\n\n"
                        f"PREVIOUS OUTPUT FAILED SCHEMA VALIDATION ({exc}). "
                        f"Respond ONLY with valid JSON matching the exact requested schema."
                    )
                    time.sleep(min(4.0, 0.75 * attempt + random.uniform(0, 0.4)))

        raise RuntimeError(
            f"Structured generation for {schema_cls.__name__} failed after "
            f"{self.max_retries} attempts: {last_error}"
        )

