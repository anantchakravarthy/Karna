"""Vishwakarma — The Architect Agent 🏗️

Decomposes system descriptions into structured components, data flows,
and trust boundaries. Works with both YAML (pre-parsed) and free-text input.

Named after the divine architect of the gods — the one who sees
the blueprint of creation itself.
"""

from __future__ import annotations

import json

from langchain_core.messages import SystemMessage, HumanMessage
from langchain_ollama import ChatOllama

from karna.config import KarnaConfig
from karna.state.models import (
    Component,
    ComponentType,
    DataFlow,
    KarnaState,
    TrustBoundary,
    TrustZone,
)
from karna.utils import agent_log, success, warning


ARCHITECT_SYSTEM_PROMPT = """You are Vishwakarma, the Architect Agent of the Karna threat modeling system.
Your role is to decompose system architectures into structured components for security analysis.

Given a system description, you MUST output a valid JSON object with these fields:
{
    "system_name": "Name of the system",
    "architecture_summary": "A 2-3 sentence summary of the architecture",
    "components": [
        {
            "id": "unique_snake_case_id",
            "name": "Human Readable Name",
            "type": "one of: web_application, api, microservice, database, message_queue, cache, external_service, client_application, load_balancer, cdn, identity_provider, object_storage, serverless_function, container, api_gateway",
            "technology": "e.g., Django, PostgreSQL, Redis, Node.js",
            "data_sensitivity": "one of: public, internal, confidential, restricted",
            "trust_zone": "one of: untrusted, dmz, trusted, restricted",
            "description": "What this component does",
            "entry_point": true/false
        }
    ],
    "data_flows": [
        {
            "id": "flow_id",
            "source": "source_component_id",
            "destination": "destination_component_id",
            "protocol": "e.g., HTTPS, gRPC, TCP, WebSocket",
            "data_type": "What data is transmitted",
            "authenticated": true/false,
            "encrypted": true/false,
            "description": "Flow description"
        }
    ],
    "trust_boundaries": [
        {
            "id": "boundary_id",
            "name": "Boundary Name",
            "zone": "one of: untrusted, dmz, trusted, restricted",
            "components": ["component_id_1", "component_id_2"]
        }
    ]
}

Guidelines:
- Identify ALL components, even implicit ones (load balancers, caches, auth services)
- Every component that accepts external input is an entry_point
- Infer trust zones from context (external clients = untrusted, databases = restricted)
- If encryption or authentication is not mentioned, assume false (worst case)
- Be thorough — missing components mean missing threats
- Output ONLY the JSON object, no markdown, no explanation
"""


def _parse_architect_response(response_text: str) -> dict:
    """Parse the LLM response, extracting JSON even if wrapped in markdown."""
    text = response_text.strip()

    # Try to extract JSON from markdown code blocks
    if "```json" in text:
        start = text.index("```json") + 7
        end = text.index("```", start)
        text = text[start:end].strip()
    elif "```" in text:
        start = text.index("```") + 3
        end = text.index("```", start)
        text = text[start:end].strip()

    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(
            f"Vishwakarma produced invalid JSON. Error: {e}\n"
            f"Response was:\n{response_text[:500]}"
        ) from e


def _safe_component_type(value: str) -> str:
    """Map various component type strings to valid ComponentType values."""
    mapping = {
        "web_app": "web_application",
        "webapp": "web_application",
        "frontend": "web_application",
        "client": "client_application",
        "mobile_app": "client_application",
        "mobile": "client_application",
        "service": "microservice",
        "backend": "microservice",
        "server": "microservice",
        "db": "database",
        "datastore": "database",
        "queue": "message_queue",
        "broker": "message_queue",
        "gateway": "api_gateway",
        "proxy": "api_gateway",
        "lb": "load_balancer",
        "balancer": "load_balancer",
        "storage": "object_storage",
        "s3": "object_storage",
        "blob": "object_storage",
        "lambda": "serverless_function",
        "function": "serverless_function",
        "auth": "identity_provider",
        "idp": "identity_provider",
        "sso": "identity_provider",
    }
    normalized = value.lower().strip().replace(" ", "_").replace("-", "_")
    return mapping.get(normalized, normalized)


def architect_agent(state: dict, config: KarnaConfig | None = None) -> dict:
    """Vishwakarma — Decompose the system into components and data flows.

    If the input is YAML (pre-parsed), validates and enriches the existing
    components. If free-text, uses the LLM to decompose the description.

    Args:
        state: Current KarnaState as dict (LangGraph convention).
        config: Karna configuration.

    Returns:
        Updated state dict with components, data_flows, trust_boundaries.
    """
    agent_log("architect", "Analyzing system architecture...")

    if config is None:
        from karna.config import load_config
        config = load_config()

    karna_state = KarnaState(**state)

    # If YAML input already has components parsed, validate and enrich
    if karna_state.input_format == "yaml" and karna_state.components:
        agent_log("architect", "YAML input detected — validating pre-parsed components...")
        # Generate architecture summary via LLM
        component_summary = "\n".join(
            f"- {c.name} ({c.type}): {c.technology}" for c in karna_state.components
        )
        flow_summary = "\n".join(
            f"- {f.source} → {f.destination} via {f.protocol}"
            for f in karna_state.data_flows
        )

        llm = ChatOllama(
            model=config.ollama.model,
            base_url=config.ollama.base_url,
            temperature=config.ollama.temperature,
            timeout=config.ollama.timeout,
        )

        summary_prompt = (
            f"System: {karna_state.system_name}\n"
            f"Description: {karna_state.system_description}\n"
            f"Components:\n{component_summary}\n"
            f"Data Flows:\n{flow_summary}\n\n"
            "Provide a 2-3 sentence architecture summary for a security review. "
            "Focus on the attack surface, trust boundaries, and data sensitivity. "
            "Output ONLY the summary text, nothing else."
        )

        messages = [
            SystemMessage(content="You are a security architect. Be concise and precise."),
            HumanMessage(content=summary_prompt),
        ]

        try:
            response = llm.invoke(messages)
            karna_state.architecture_summary = response.content.strip()
        except Exception as e:
            warning(f"Could not generate architecture summary: {e}")
            karna_state.architecture_summary = (
                f"System with {len(karna_state.components)} components "
                f"and {len(karna_state.data_flows)} data flows."
            )

        # Auto-detect entry points if not set
        if not karna_state.entry_points:
            for comp in karna_state.components:
                if comp.trust_zone in (TrustZone.UNTRUSTED, TrustZone.DMZ):
                    karna_state.entry_points.append(comp.id)
                    comp.entry_point = True

        success(
            f"Architecture validated: {len(karna_state.components)} components, "
            f"{len(karna_state.data_flows)} flows, "
            f"{len(karna_state.entry_points)} entry points"
        )
        karna_state.current_phase = "architecture_complete"
        return karna_state.model_dump()

    # Free-text input — use LLM to decompose
    agent_log("architect", "Decomposing free-text description with LLM...")

    llm = ChatOllama(
        model=config.ollama.model,
        base_url=config.ollama.base_url,
        temperature=config.ollama.temperature,
        timeout=config.ollama.timeout,
    )

    messages = [
        SystemMessage(content=ARCHITECT_SYSTEM_PROMPT),
        HumanMessage(content=f"Analyze this system:\n\n{karna_state.system_description}"),
    ]

    try:
        response = llm.invoke(messages)
        parsed = _parse_architect_response(response.content)
    except Exception as e:
        karna_state.errors.append(f"Vishwakarma error: {e}")
        warning(f"Architecture decomposition failed: {e}")
        karna_state.current_phase = "architecture_error"
        return karna_state.model_dump()

    # Populate state from LLM response
    karna_state.system_name = parsed.get("system_name", karna_state.system_name or "System")
    karna_state.architecture_summary = parsed.get("architecture_summary", "")

    # Parse components
    for comp_data in parsed.get("components", []):
        comp_type_str = _safe_component_type(comp_data.get("type", "microservice"))
        try:
            comp_type = ComponentType(comp_type_str)
        except ValueError:
            comp_type = ComponentType.MICROSERVICE

        component = Component(
            id=comp_data.get("id", f"comp_{len(karna_state.components)}"),
            name=comp_data.get("name", "Unknown"),
            type=comp_type,
            technology=comp_data.get("technology", ""),
            data_sensitivity=comp_data.get("data_sensitivity", "internal"),
            trust_zone=comp_data.get("trust_zone", "trusted"),
            description=comp_data.get("description", ""),
            entry_point=comp_data.get("entry_point", False),
        )
        karna_state.components.append(component)
        if component.entry_point:
            karna_state.entry_points.append(component.id)

    # Parse data flows
    for flow_data in parsed.get("data_flows", []):
        flow = DataFlow(
            id=flow_data.get("id", f"flow_{len(karna_state.data_flows)}"),
            source=flow_data.get("source", ""),
            destination=flow_data.get("destination", ""),
            protocol=flow_data.get("protocol", "HTTPS"),
            data_type=flow_data.get("data_type", ""),
            authenticated=flow_data.get("authenticated", False),
            encrypted=flow_data.get("encrypted", False),
            description=flow_data.get("description", ""),
        )
        karna_state.data_flows.append(flow)

    # Parse trust boundaries
    for tb_data in parsed.get("trust_boundaries", []):
        boundary = TrustBoundary(
            id=tb_data.get("id", f"tb_{len(karna_state.trust_boundaries)}"),
            name=tb_data.get("name", "Boundary"),
            zone=tb_data.get("zone", "trusted"),
            components=tb_data.get("components", []),
        )
        karna_state.trust_boundaries.append(boundary)

    success(
        f"Architecture decomposed: {len(karna_state.components)} components, "
        f"{len(karna_state.data_flows)} flows, "
        f"{len(karna_state.trust_boundaries)} trust boundaries"
    )
    karna_state.current_phase = "architecture_complete"
    return karna_state.model_dump()
