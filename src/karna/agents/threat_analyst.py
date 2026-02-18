"""Shakuni — The Threat Analyst Agent ⚔️

Performs STRIDE-per-element analysis on the decomposed architecture.
Identifies threats for each component and data flow, generates attack
scenarios, and maps to MITRE ATT&CK techniques and CWE weaknesses.

Named after the master strategist who could foresee every possible
move on the board of war.
"""

from __future__ import annotations

import json

from langchain_core.messages import SystemMessage, HumanMessage
from langchain_ollama import ChatOllama

from karna.config import KarnaConfig
from karna.state.models import KarnaState, Threat
from karna.utils import agent_log, success, warning


THREAT_ANALYST_SYSTEM_PROMPT = """You are Shakuni, the Threat Analyst Agent of the Karna threat modeling system.
You are an expert in STRIDE threat modeling, MITRE ATT&CK, and application security.

Given a system architecture with components and data flows, perform STRIDE-per-element analysis.

For EACH component and data flow, identify relevant threats across these categories:
- Spoofing: Can an attacker impersonate a user or component?
- Tampering: Can data be modified in transit or at rest?
- Repudiation: Can actions be performed without audit trails?
- Information Disclosure: Can sensitive data leak?
- Denial of Service: Can the component be overwhelmed?
- Elevation of Privilege: Can an attacker gain unauthorized access?

Output a JSON array of threat objects:
[
    {
        "id": "T-001",
        "category": "Spoofing|Tampering|Repudiation|Information Disclosure|Denial of Service|Elevation of Privilege",
        "title": "Short threat title",
        "description": "Detailed description of the threat",
        "affected_component": "component_id",
        "affected_flow": "flow_id or empty string",
        "attack_scenario": "Step by step: 1. Attacker does X, 2. This leads to Y...",
        "likelihood": "Critical|High|Medium|Low",
        "impact": "Critical|High|Medium|Low",
        "mitre_technique_id": "T1078 or similar ATT&CK ID",
        "mitre_technique_name": "Valid Accounts or similar",
        "cwe_id": "CWE-287 or similar",
        "cwe_name": "Improper Authentication or similar"
    }
]

Guidelines:
- Focus on REALISTIC threats, not theoretical ones
- Entry points and external-facing components get extra scrutiny
- Unencrypted flows are HIGH risk for Information Disclosure
- Unauthenticated flows are HIGH risk for Spoofing
- Databases with restricted data need extra Tampering/Disclosure analysis
- Include at least one threat per component
- Aim for 3-5 threats per component, prioritizing the most impactful
- Map EVERY threat to a MITRE ATT&CK technique and CWE where possible
- Output ONLY the JSON array, no markdown wrapping, no explanation
"""


def _parse_threats_response(response_text: str) -> list[dict]:
    """Parse the LLM threat analysis response into a list of threat dicts."""
    text = response_text.strip()

    # Extract JSON from markdown code blocks if present
    if "```json" in text:
        start = text.index("```json") + 7
        end = text.index("```", start)
        text = text[start:end].strip()
    elif "```" in text:
        start = text.index("```") + 3
        end = text.index("```", start)
        text = text[start:end].strip()

    # Handle case where LLM wraps in an object
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict) and "threats" in parsed:
            return parsed["threats"]
        if isinstance(parsed, list):
            return parsed
        return [parsed]
    except json.JSONDecodeError as e:
        raise ValueError(
            f"Shakuni produced invalid JSON. Error: {e}\n"
            f"Response preview:\n{response_text[:500]}"
        ) from e


def _build_architecture_context(state: KarnaState) -> str:
    """Build a concise architecture description for the threat analyst prompt."""
    lines = [
        f"System: {state.system_name}",
        f"Description: {state.system_description}",
        f"\nArchitecture Summary: {state.architecture_summary}",
        "\n--- COMPONENTS ---",
    ]

    for comp in state.components:
        entry = " [ENTRY POINT]" if comp.entry_point else ""
        lines.append(
            f"  [{comp.id}] {comp.name} | Type: {comp.type} | "
            f"Tech: {comp.technology} | Zone: {comp.trust_zone} | "
            f"Data: {comp.data_sensitivity}{entry}"
        )

    lines.append("\n--- DATA FLOWS ---")
    for flow in state.data_flows:
        auth = "authenticated" if flow.authenticated else "UNAUTHENTICATED"
        enc = "encrypted" if flow.encrypted else "UNENCRYPTED"
        lines.append(
            f"  [{flow.id}] {flow.source} → {flow.destination} | "
            f"Protocol: {flow.protocol} | Data: {flow.data_type} | "
            f"{auth} | {enc}"
        )

    if state.trust_boundaries:
        lines.append("\n--- TRUST BOUNDARIES ---")
        for tb in state.trust_boundaries:
            lines.append(
                f"  [{tb.id}] {tb.name} | Zone: {tb.zone} | "
                f"Components: {', '.join(tb.components)}"
            )

    if state.entry_points:
        lines.append(f"\n--- ENTRY POINTS ---")
        lines.append(f"  {', '.join(state.entry_points)}")

    return "\n".join(lines)


def threat_analyst_agent(state: dict, config: KarnaConfig | None = None) -> dict:
    """Shakuni — Perform STRIDE threat analysis on the architecture.

    Args:
        state: Current KarnaState as dict.
        config: Karna configuration.

    Returns:
        Updated state dict with identified threats.
    """
    agent_log("threat_analyst", "Commencing STRIDE threat analysis...")

    if config is None:
        from karna.config import load_config
        config = load_config()

    karna_state = KarnaState(**state)

    if not karna_state.components:
        warning("No components found — cannot perform threat analysis")
        karna_state.errors.append("Shakuni: No components to analyze")
        return karna_state.model_dump()

    # Build context for the LLM
    context = _build_architecture_context(karna_state)

    llm = ChatOllama(
        model=config.ollama.model,
        base_url=config.ollama.base_url,
        temperature=config.ollama.temperature,
        timeout=config.ollama.timeout,
    )

    messages = [
        SystemMessage(content=THREAT_ANALYST_SYSTEM_PROMPT),
        HumanMessage(content=f"Perform STRIDE threat analysis:\n\n{context}"),
    ]

    try:
        agent_log("threat_analyst", "Analyzing threats per component...")
        response = llm.invoke(messages)
        threat_dicts = _parse_threats_response(response.content)
    except Exception as e:
        karna_state.errors.append(f"Shakuni error: {e}")
        warning(f"Threat analysis failed: {e}")
        karna_state.current_phase = "threat_analysis_error"
        return karna_state.model_dump()

    # Parse threats into Threat objects
    valid_component_ids = {c.id for c in karna_state.components}

    for i, threat_data in enumerate(threat_dicts):
        # Validate affected component exists
        affected = threat_data.get("affected_component", "")
        if affected not in valid_component_ids:
            # Try to match by partial name
            for comp in karna_state.components:
                if affected.lower() in comp.id.lower() or affected.lower() in comp.name.lower():
                    affected = comp.id
                    break
            else:
                if karna_state.components:
                    affected = karna_state.components[0].id

        threat = Threat(
            id=threat_data.get("id", f"T-{i + 1:03d}"),
            category=threat_data.get("category", "Information Disclosure"),
            title=threat_data.get("title", "Unspecified Threat"),
            description=threat_data.get("description", ""),
            affected_component=affected,
            affected_flow=threat_data.get("affected_flow", ""),
            attack_scenario=threat_data.get("attack_scenario", ""),
            likelihood=threat_data.get("likelihood", "Medium"),
            impact=threat_data.get("impact", "Medium"),
            mitre_technique_id=threat_data.get("mitre_technique_id", ""),
            mitre_technique_name=threat_data.get("mitre_technique_name", ""),
            cwe_id=threat_data.get("cwe_id", ""),
            cwe_name=threat_data.get("cwe_name", ""),
        )
        karna_state.threats.append(threat)

    # Calculate risk scores
    for threat in karna_state.threats:
        severity_map = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Informational": 0}
        likelihood_score = severity_map.get(threat.likelihood, 2)
        impact_score = severity_map.get(threat.impact, 2)
        combined = (likelihood_score + impact_score) / 2
        if combined >= 3.5:
            threat.risk_score = "Critical"
        elif combined >= 2.5:
            threat.risk_score = "High"
        elif combined >= 1.5:
            threat.risk_score = "Medium"
        else:
            threat.risk_score = "Low"

    by_category = {}
    for t in karna_state.threats:
        by_category[t.category] = by_category.get(t.category, 0) + 1

    category_summary = ", ".join(f"{k}: {v}" for k, v in sorted(by_category.items()))
    success(f"Identified {len(karna_state.threats)} threats [{category_summary}]")

    karna_state.current_phase = "threat_analysis_complete"
    return karna_state.model_dump()
