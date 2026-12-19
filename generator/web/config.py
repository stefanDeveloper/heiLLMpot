"""Web-specific generator configuration (strictly decoupled from SSH)."""

from __future__ import annotations

from pydantic import BaseModel, Field


class WebGenConfig(BaseModel):
    """Web honeypot generation parameters (routes, stack, APIs, HTTP headers)."""

    context_name: str = "university"
    output_dir: str = "generated_sites"
    provider: str = "ollama"
    coding_model: str = "kimi-k2.7-code:cloud"
    reasoning_model: str | None = None
    agent_depth: str = "standard"
    temperature: float = 0.3
    server_profile: str = "nginx_1_24"
    frontend_stack: str = "bootstrap5"
    backend_stack: str = "python-fastapi"
    routes: list[str] = Field(default_factory=lambda: ["/", "/login", "/dashboard"])
    api_endpoints: list[str] = Field(default_factory=lambda: ["/api/v1/users/{id}"])
    vulnerability_presets: list[str] = Field(default_factory=list)
    http_headers: dict[str, str] = Field(
        default_factory=lambda: {"X-Frame-Options": "SAMEORIGIN"}
    )
    template_style: str = "institutional-portal"

