"""
generator package — heiLLMpot offline honeypot generation toolkit.

Layout
------
generator.shared   Domain-agnostic foundation (InstitutionContext, SchemaLLMClient, utils)
generator.web      Independent Web site generation pipeline (``WebGenConfig``, ``sitegen``)
generator.ssh      Independent pre-generated SSH host pipeline (``SshGenConfig``, ``cli``)
generator.cli      Dispatcher supporting ``--target web|ssh``
"""

from __future__ import annotations

from typing import Any


def __getattr__(name: str) -> Any:
    if name == "OllamaClient":
        from .web.client import OllamaClient
        return OllamaClient
    if name in ("DeploymentContext", "SERVER_PROFILES"):
        from .web import context as _ctx
        return getattr(_ctx, name)
    if name in ("clean_html", "validate_html_basic", "extract_json"):
        from .web import html_utils as _hu
        return getattr(_hu, name)
    if name in ("generate_site", "build_context"):
        from .web import site_generator as _sg
        return getattr(_sg, name)
    if name == "prompts":
        from .web.sitegen import prompts as _prompts
        return _prompts
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
