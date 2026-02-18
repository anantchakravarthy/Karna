"""Tests for Karna configuration."""

import os
import pytest

from karna.config import KarnaConfig, load_config


class TestKarnaConfig:
    """Test configuration loading and defaults."""

    def test_default_config(self):
        config = KarnaConfig()
        assert config.ollama.model == "llama3.1:8b"
        assert config.ollama.base_url == "http://localhost:11434"
        assert config.ollama.temperature == 0.3
        assert config.interactive is True
        assert config.output.html_report is True

    def test_load_config_defaults(self):
        config = load_config()
        assert config.ollama.model == "llama3.1:8b"
        assert config.intelligence.cache_ttl_hours == 24

    def test_env_var_override(self, monkeypatch):
        monkeypatch.setenv("KARNA_OLLAMA_MODEL", "mistral:7b")
        config = load_config()
        assert config.ollama.model == "mistral:7b"

    def test_env_var_verbose(self, monkeypatch):
        monkeypatch.setenv("KARNA_VERBOSE", "true")
        config = load_config()
        assert config.verbose is True

    def test_temperature_bounds(self):
        config = KarnaConfig()
        config.ollama.temperature = 0.0
        assert config.ollama.temperature == 0.0

        with pytest.raises(Exception):
            from pydantic import ValidationError
            from karna.config import OllamaConfig
            OllamaConfig(temperature=3.0)  # exceeds max
