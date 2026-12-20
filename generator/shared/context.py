"""Domain-agnostic institutional context shared by Web and SSH generators."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, field_validator

from .utils import read_json
from ..web.sitegen.context import DeploymentContext, build_context


_SECTOR_DEFAULTS: dict[str, dict[str, Any]] = {
    "university": {
        "organization_name": "Rhein-Neckar Technical University",
        "domain": "rntu-heidelberg.de",
        "sector": "Higher Education & Research",
        "departments": ["Central IT Services (ZIM)", "Faculty of Computer Science", "Campus Administration"],
        "location": "Heidelberg, Germany",
        "country": "DE",
        "timezone": "Europe/Berlin",
        "language": "English",
        "naming_convention": "first-initial + last-name lowercase (e.g. mweber, akeller)",
    },
    "hospital": {
        "organization_name": "St. Claraspital Regional Medical Center",
        "domain": "claraspital-med.org",
        "sector": "Healthcare & Clinical Informatics",
        "departments": ["Clinical Informatics", "Radiology Systems", "Health IT Operations"],
        "location": "Basel, Switzerland",
        "country": "CH",
        "timezone": "Europe/Zurich",
        "language": "English",
        "naming_convention": "first-initial + last-name lowercase (e.g. tmeier, lhofmann)",
    },
    "bank": {
        "organization_name": "Nordwest Handelsbank AG",
        "domain": "nordwest-handelsbank.eu",
        "sector": "Financial Services & Core Banking",
        "departments": ["Core Banking Infrastructure", "Treasury Operations", "Risk & Compliance IT"],
        "location": "Frankfurt am Main, Germany",
        "country": "DE",
        "timezone": "Europe/Berlin",
        "language": "English",
        "naming_convention": "first-initial + last-name lowercase (e.g. hschmidt, kbraun)",
    },
    "government": {
        "organization_name": "Municipal Administration Neckarkreis",
        "domain": "neckarkreis-verwaltung.de",
        "sector": "Public Sector & eGovernment",
        "departments": ["eGovernment & IT Operations", "Citizen Services", "Records Registry"],
        "location": "Stuttgart, Germany",
        "country": "DE",
        "timezone": "Europe/Berlin",
        "language": "English",
        "naming_convention": "first-initial + last-name lowercase (e.g. fbecker, mrichter)",
    },
    "corporate": {
        "organization_name": "Vektorwerk Industrietechnik GmbH",
        "domain": "vektorwerk-group.com",
        "sector": "Industrial Manufacturing & Enterprise IT",
        "departments": ["Platform Operations", "ERP Engineering", "Supply Chain Systems"],
        "location": "Munich, Germany",
        "country": "DE",
        "timezone": "Europe/Berlin",
        "language": "English",
        "naming_convention": "first-initial + last-name lowercase (e.g. jbauer, snovak)",
    },
    "ai_company": {
        "organization_name": "Helios Inference Labs",
        "domain": "helios-labs.ai",
        "sector": "Artificial Intelligence & Cloud Infrastructure",
        "departments": ["ML Infrastructure", "Platform Engineering", "Inference SRE"],
        "location": "San Francisco, US",
        "country": "US",
        "timezone": "America/Los_Angeles",
        "language": "English",
        "naming_convention": "first-initial + last-name lowercase (e.g. mchen, erodriguez)",
    },
}


class InstitutionContext(BaseModel):
    """Generic institutional metadata shared across independent honeypot services."""

    context_name: str = "university"
    organization_name: str = "Rhein-Neckar Technical University"
    domain: str = "rntu-heidelberg.de"
    sector: str = "Higher Education & Research"
    departments: list[str] = Field(default_factory=lambda: ["Central IT Services"])
    location: str = "Heidelberg, Germany"
    country: str = "DE"
    timezone: str = "Europe/Berlin"
    language: str = "English"
    naming_convention: str = "first-initial + last-name lowercase (e.g. mweber, akeller)"
    prompt_guidance: str = ""

    @field_validator("organization_name")
    @classmethod
    def _non_empty_org(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("organization_name must not be empty")
        return v.strip()

    @field_validator("domain")
    @classmethod
    def _valid_domain(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if "." not in cleaned or " " in cleaned:
            raise ValueError(f"domain invalid: {v!r}")
        return cleaned

    @property
    def base_domain(self) -> str:
        parts = self.domain.split(".")
        return ".".join(parts[-2:]) if len(parts) > 2 else self.domain

    @property
    def primary_department(self) -> str:
        return self.departments[0] if self.departments else "IT Operations"

    @classmethod
    def from_deployment_context(
        cls,
        dep: DeploymentContext,
        *,
        organization_name: str = "",
        domain: str = "",
        department: str = "",
        country: str = "",
        location: str = "",
        language: str = "",
    ) -> "InstitutionContext":
        norm_key = dep.context_name.strip().lower().replace(" ", "_")
        defaults = _SECTOR_DEFAULTS.get(norm_key, _SECTOR_DEFAULTS["corporate"])
        depts = [department] if department else list(defaults["departments"])
        return cls(
            context_name=norm_key,
            organization_name=organization_name or defaults["organization_name"],
            domain=domain or defaults["domain"],
            sector=defaults["sector"],
            departments=depts,
            location=location or defaults["location"],
            country=country or dep.tls_country or defaults["country"],
            timezone=defaults["timezone"],
            language=language or defaults["language"],
            naming_convention=dep.name_style or defaults["naming_convention"],
            prompt_guidance=dep.prompt_guidance or "",
        )

    @classmethod
    def resolve(
        cls,
        context_arg: str = "university",
        *,
        organization_name: str = "",
        domain: str = "",
        department: str = "",
        country: str = "",
        location: str = "",
        language: str = "",
    ) -> "InstitutionContext":
        """Load either an InstitutionContext JSON file or a built-in sector preset."""
        candidate = Path(context_arg)
        if candidate.suffix == ".json" and candidate.exists():
            raw = read_json(candidate, {})
            if isinstance(raw, dict) and "organization_name" in raw and "domain" in raw:
                inst = cls.model_validate(raw)
                updates: dict[str, Any] = {}
                if organization_name:
                    updates["organization_name"] = organization_name
                if domain:
                    updates["domain"] = domain
                if department:
                    updates["departments"] = [department]
                if country:
                    updates["country"] = country
                if location:
                    updates["location"] = location
                if language:
                    updates["language"] = language
                return inst.model_copy(update=updates) if updates else inst

        dep = build_context(context_arg)
        return cls.from_deployment_context(
            dep,
            organization_name=organization_name,
            domain=domain,
            department=department,
            country=country,
            location=location,
            language=language,
        )

