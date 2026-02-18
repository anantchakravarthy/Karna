"""Tests for YAML and text parsers."""

import pytest
import tempfile
from pathlib import Path

from karna.parsers.yaml_parser import parse_yaml_input
from karna.parsers.text_parser import parse_text_input


VALID_YAML = """
system:
  name: Test System
  description: A simple test system for unit testing

components:
  - id: web_app
    name: Web Application
    type: web_application
    technology: Django
    trust_zone: dmz
    data_sensitivity: confidential
    entry_point: true

  - id: database
    name: PostgreSQL DB
    type: database
    technology: PostgreSQL 16
    trust_zone: restricted
    data_sensitivity: restricted

data_flows:
  - id: flow_1
    from: web_app
    to: database
    protocol: TCP
    data: SQL queries
    authenticated: true
    encrypted: true
"""


class TestYAMLParser:
    """Test YAML parser functionality."""

    def test_parse_valid_yaml_string(self):
        state = parse_yaml_input(VALID_YAML)
        assert state.system_name == "Test System"
        assert len(state.components) == 2
        assert len(state.data_flows) == 1
        assert state.input_format == "yaml"

    def test_parse_yaml_file(self):
        with tempfile.NamedTemporaryFile(
            suffix=".yaml", mode="w", delete=False, encoding="utf-8"
        ) as f:
            f.write(VALID_YAML)
            f.flush()
            state = parse_yaml_input(f.name)

        assert state.system_name == "Test System"
        assert len(state.components) == 2
        Path(f.name).unlink()

    def test_parse_entry_points(self):
        state = parse_yaml_input(VALID_YAML)
        assert "web_app" in state.entry_points

    def test_invalid_yaml_syntax(self):
        with pytest.raises(ValueError, match="Invalid YAML"):
            parse_yaml_input("{ invalid: yaml: [}")

    def test_empty_yaml(self):
        with pytest.raises(ValueError):
            parse_yaml_input("")

    def test_missing_components(self):
        yaml_str = """
system:
  name: Test
  description: Test
"""
        with pytest.raises(ValueError):
            parse_yaml_input(yaml_str)


class TestTextParser:
    """Test free-text parser functionality."""

    def test_parse_valid_text(self):
        desc = (
            "Our system is an e-commerce platform with a React frontend, "
            "Node.js API gateway, PostgreSQL database, and Redis cache."
        )
        state = parse_text_input(desc)
        assert state.system_description == desc
        assert state.input_format == "text"
        assert state.current_phase == "input"

    def test_empty_text_raises(self):
        with pytest.raises(ValueError, match="cannot be empty"):
            parse_text_input("")

    def test_short_text_raises(self):
        with pytest.raises(ValueError, match="too short"):
            parse_text_input("hello")

    def test_text_sanitization(self):
        dirty = "Hello\x00World\x01Test\nNewline"
        state = parse_text_input(
            dirty + " " * 20  # pad to meet length requirement
        )
        assert "\x00" not in state.system_description
        assert "\x01" not in state.system_description
        assert "\n" in state.system_description  # newlines preserved

    def test_long_text_raises(self):
        with pytest.raises(ValueError, match="50,000"):
            parse_text_input("A" * 60_000)
