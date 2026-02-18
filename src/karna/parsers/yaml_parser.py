"""YAML Parser — Parses structured YAML system descriptions into KarnaState.

Validates input against the expected schema using Pydantic.
Sanitizes all string inputs to prevent injection.
"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from karna.state.models import (
    Component,
    ComponentType,
    DataFlow,
    DataSensitivity,
    KarnaState,
    TrustBoundary,
    TrustZone,
    YAMLSystemInput,
)
from karna.utils import error, info


def _sanitize_string(value: str) -> str:
    """Sanitize string input — strip control characters, limit length."""
    if not isinstance(value, str):
        return str(value)
    # Remove null bytes and control characters (except newline, tab)
    cleaned = "".join(
        c for c in value
        if c in ("\n", "\t") or (ord(c) >= 32 and ord(c) != 127)
    )
    # Limit length to prevent memory exhaustion
    return cleaned[:10_000]


def _safe_enum_get(enum_class: type, value: str, default: object) -> object:
    """Safely get an enum value with fallback to default."""
    try:
        return enum_class(value)
    except ValueError:
        # Try case-insensitive match
        for member in enum_class:
            if member.value.lower() == value.lower():
                return member
        return default


def parse_yaml_input(input_source: str | Path) -> KarnaState:
    """Parse a YAML file or string into KarnaState.

    Args:
        input_source: Path to YAML file or YAML string content.

    Returns:
        KarnaState populated with parsed system architecture.

    Raises:
        ValueError: If the YAML is invalid or fails schema validation.
    """
    # Load YAML content
    raw_content: str
    if isinstance(input_source, Path) or (
        isinstance(input_source, str) and Path(input_source).exists()
    ):
        path = Path(input_source)
        if path.stat().st_size > 1_000_000:  # 1MB limit
            raise ValueError("YAML file exceeds 1MB size limit")
        raw_content = path.read_text(encoding="utf-8")
    else:
        raw_content = str(input_source)

    # Parse YAML safely (yaml.safe_load prevents arbitrary code execution)
    try:
        data = yaml.safe_load(raw_content)
    except yaml.YAMLError as e:
        raise ValueError(f"Invalid YAML syntax: {e}") from e

    if not isinstance(data, dict):
        raise ValueError("YAML root must be a mapping/dictionary")

    # Validate against schema
    try:
        validated = YAMLSystemInput(**data)
    except ValidationError as e:
        raise ValueError(f"YAML schema validation failed:\n{e}") from e

    # Build state
    state = KarnaState(
        system_name=_sanitize_string(validated.system.get("name", "Unnamed System")),
        system_description=_sanitize_string(
            validated.system.get("description", "No description provided")
        ),
        input_format="yaml",
    )

    # Parse components
    for comp_data in validated.components:
        comp_type = _safe_enum_get(
            ComponentType, comp_data.get("type", "microservice"), ComponentType.MICROSERVICE
        )
        data_sens = _safe_enum_get(
            DataSensitivity,
            comp_data.get("data_sensitivity", "internal"),
            DataSensitivity.INTERNAL,
        )
        trust = _safe_enum_get(
            TrustZone, comp_data.get("trust_zone", "trusted"), TrustZone.TRUSTED
        )

        component = Component(
            id=_sanitize_string(comp_data.get("id", f"comp_{len(state.components)}")),
            name=_sanitize_string(comp_data.get("name", "Unnamed Component")),
            type=comp_type,
            technology=_sanitize_string(comp_data.get("technology", "")),
            version=_sanitize_string(comp_data.get("version", "")),
            data_sensitivity=data_sens,
            trust_zone=trust,
            description=_sanitize_string(comp_data.get("description", "")),
            entry_point=bool(comp_data.get("entry_point", False)),
        )
        state.components.append(component)

        # Track entry points
        if component.entry_point:
            state.entry_points.append(component.id)

    # Parse data flows
    for i, flow_data in enumerate(validated.data_flows):
        flow = DataFlow(
            id=_sanitize_string(flow_data.get("id", f"flow_{i}")),
            source=_sanitize_string(flow_data.get("from", flow_data.get("source", ""))),
            destination=_sanitize_string(flow_data.get("to", flow_data.get("destination", ""))),
            protocol=_sanitize_string(flow_data.get("protocol", "HTTPS")),
            data_type=_sanitize_string(flow_data.get("data", flow_data.get("data_type", ""))),
            authenticated=bool(flow_data.get("authenticated", False)),
            encrypted=bool(flow_data.get("encrypted", True)),
            description=_sanitize_string(flow_data.get("description", "")),
        )
        state.data_flows.append(flow)

    # Parse trust boundaries (optional)
    if validated.trust_boundaries:
        for tb_data in validated.trust_boundaries:
            zone = _safe_enum_get(
                TrustZone, tb_data.get("zone", "trusted"), TrustZone.TRUSTED
            )
            boundary = TrustBoundary(
                id=_sanitize_string(tb_data.get("id", f"tb_{len(state.trust_boundaries)}")),
                name=_sanitize_string(tb_data.get("name", "Unnamed Boundary")),
                zone=zone,
                components=tb_data.get("components", []),
            )
            state.trust_boundaries.append(boundary)

    info(f"Parsed {len(state.components)} components, {len(state.data_flows)} data flows")
    return state


def parse_yaml_file(filepath: str | Path) -> KarnaState:
    """Convenience function to parse a YAML file.

    Args:
        filepath: Path to the YAML file.

    Returns:
        Parsed KarnaState.
    """
    path = Path(filepath)
    if not path.exists():
        raise FileNotFoundError(f"YAML file not found: {filepath}")
    if not path.suffix.lower() in (".yaml", ".yml"):
        error(f"Expected .yaml or .yml file, got: {path.suffix}")
    return parse_yaml_input(path)
