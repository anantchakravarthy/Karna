"""Karna Configuration — Secure configuration management.

Configuration priority (highest to lowest):
1. Environment variables (KARNA_ prefix)
2. Config file (~/.karna/config.yaml)
3. Default values

No secrets are ever stored in code or logged.
"""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel, Field


class OllamaConfig(BaseModel):
    """Ollama LLM configuration."""
    base_url: str = Field(
        default="http://localhost:11434",
        description="Ollama API base URL",
    )
    model: str = Field(
        default="llama3.1:8b",
        description="Ollama model name to use",
    )
    temperature: float = Field(
        default=0.3,
        ge=0.0,
        le=2.0,
        description="LLM temperature — lower for more deterministic threat analysis",
    )
    timeout: int = Field(
        default=120,
        description="Request timeout in seconds",
    )


class IntelligenceConfig(BaseModel):
    """External intelligence source configuration."""
    nvd_api_key: str = Field(
        default="",
        description="NVD API key for higher rate limits (optional)",
    )
    nvd_base_url: str = Field(
        default="https://services.nvd.nist.gov/rest/json/cves/2.0",
        description="NVD API v2 base URL",
    )
    mitre_attack_version: str = Field(
        default="15.1",
        description="MITRE ATT&CK version",
    )
    cache_dir: str = Field(
        default="",
        description="Directory for caching intelligence data",
    )
    cache_ttl_hours: int = Field(
        default=24,
        description="Cache time-to-live in hours",
    )


class OutputConfig(BaseModel):
    """Output configuration."""
    output_dir: str = Field(
        default="./output",
        description="Directory for generated reports",
    )
    html_report: bool = Field(default=True, description="Generate HTML report")
    cli_report: bool = Field(default=True, description="Display Rich CLI report")
    sarif_report: bool = Field(default=False, description="Generate SARIF output")
    include_dfd: bool = Field(default=True, description="Include DFD diagrams")


class KarnaConfig(BaseModel):
    """Root configuration for Karna."""
    ollama: OllamaConfig = Field(default_factory=OllamaConfig)
    intelligence: IntelligenceConfig = Field(default_factory=IntelligenceConfig)
    output: OutputConfig = Field(default_factory=OutputConfig)
    verbose: bool = Field(default=False, description="Enable verbose logging")
    interactive: bool = Field(
        default=True,
        description="Enable interactive mode with user review checkpoints",
    )


def load_config() -> KarnaConfig:
    """Load configuration with environment variable overrides.

    Environment variables use the KARNA_ prefix:
    - KARNA_OLLAMA_MODEL → ollama.model
    - KARNA_OLLAMA_BASE_URL → ollama.base_url
    - KARNA_NVD_API_KEY → intelligence.nvd_api_key
    - KARNA_OUTPUT_DIR → output.output_dir
    - KARNA_VERBOSE → verbose
    """
    config = KarnaConfig()

    # Override from environment variables (secure — no defaults with secrets)
    env_mappings: dict[str, tuple[str, str, type]] = {
        "KARNA_OLLAMA_MODEL": ("ollama", "model", str),
        "KARNA_OLLAMA_BASE_URL": ("ollama", "base_url", str),
        "KARNA_OLLAMA_TEMPERATURE": ("ollama", "temperature", float),
        "KARNA_NVD_API_KEY": ("intelligence", "nvd_api_key", str),
        "KARNA_OUTPUT_DIR": ("output", "output_dir", str),
        "KARNA_VERBOSE": ("", "verbose", bool),
    }

    for env_var, (section, attr, type_cast) in env_mappings.items():
        value = os.environ.get(env_var)
        if value is not None:
            if type_cast is bool:
                parsed_value = value.lower() in ("true", "1", "yes")
                setattr(config, attr, parsed_value)
            elif section:
                sub_config = getattr(config, section)
                setattr(sub_config, attr, type_cast(value))

    # Set cache directory default if not specified
    if not config.intelligence.cache_dir:
        config.intelligence.cache_dir = str(
            Path.home() / ".karna" / "cache"
        )

    return config
