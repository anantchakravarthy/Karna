"""Text Parser — Converts free-text system descriptions into KarnaState.

Uses the LLM (Vishwakarma agent) to interpret unstructured text.
This module provides the initial parsing; the Architect Agent
will refine the output.
"""

from __future__ import annotations

from karna.state.models import KarnaState
from karna.utils import info


def parse_text_input(description: str) -> KarnaState:
    """Parse a free-text system description into an initial KarnaState.

    The text is stored as-is in the state. The Architect Agent (Vishwakarma)
    will use the LLM to decompose it into components, data flows, and
    trust boundaries during the analysis phase.

    Args:
        description: Free-text description of the system architecture.

    Returns:
        KarnaState with the raw description ready for agent processing.

    Raises:
        ValueError: If the description is empty or too short.
    """
    # Input validation
    if not description or not description.strip():
        raise ValueError("System description cannot be empty")

    cleaned = description.strip()

    if len(cleaned) < 20:
        raise ValueError(
            "Description too short — please provide at least a few sentences "
            "describing your system architecture, components, and data flows."
        )

    # Limit input size to prevent abuse
    if len(cleaned) > 50_000:
        raise ValueError(
            "Description exceeds 50,000 character limit. "
            "Please use YAML format for very large system descriptions."
        )

    # Remove null bytes and control characters
    sanitized = "".join(
        c for c in cleaned
        if c in ("\n", "\t", "\r") or (ord(c) >= 32 and ord(c) != 127)
    )

    state = KarnaState(
        system_description=sanitized,
        input_format="text",
        current_phase="input",
    )

    info(f"Loaded free-text description ({len(sanitized)} characters)")
    info("Vishwakarma (Architect Agent) will decompose this into structured components.")

    return state
