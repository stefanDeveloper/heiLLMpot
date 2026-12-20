"""LLM provider clients used by the site generator.

The implementation now lives in :mod:`generator.shared.llm` so that the Web and
SSH pipelines share one provider layer. This module re-exports every public and
private name so existing imports (``from .clients import _generate_with_retry``)
keep working unchanged.
"""

from __future__ import annotations

from ...shared import llm as _llm
from ...shared.llm import *  # noqa: F401,F403
from ...shared.llm import (  # noqa: F401  (explicit private re-exports)
    API_KEY_ENV_VARS,
    DEFAULT_BASE_URLS,
    DEFAULT_MODELS,
    PROVIDER_ALIASES,
    AnthropicClient,
    GoogleClient,
    HostedLLMClient,
    OllamaClient,
    OpenAIClient,
    _generate_with_retry,
    create_llm_client,
    normalize_provider,
    resolve_api_key,
)

# Re-export any remaining helpers (including underscore-prefixed ones).
globals().update({k: v for k, v in vars(_llm).items()
                  if not k.startswith("__") and k not in globals()})
