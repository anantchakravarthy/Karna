"""Vidura — The Mitigation Advisor Agent 🛡️

Analyzes identified threats and vulnerabilities to recommend
prioritized, actionable security mitigations mapped to industry
standards (OWASP, NIST 800-53, CIS).

Named after the wisest counselor in the Mahabharata —
the one whose advice, if heeded, would have prevented the great war.
"""

from __future__ import annotations

import json

from langchain_core.messages import SystemMessage, HumanMessage
from langchain_ollama import ChatOllama

from karna.config import KarnaConfig
from karna.state.models import KarnaState, Mitigation
from karna.utils import agent_log, success, warning


MITIGATION_SYSTEM_PROMPT = """You are Vidura, the Mitigation Advisor of the Karna threat modeling system.
You are an expert in security controls, OWASP ASVS, NIST 800-53, and CIS benchmarks.

Given identified threats and vulnerabilities, recommend specific, actionable mitigations.

For EACH threat, provide a mitigation with:
1. A clear, implementable fix (not just "use encryption" — specify HOW)
2. Code examples or configuration snippets where applicable
3. Mapping to industry standards (OWASP, NIST, CIS controls)
4. Priority based on risk score and implementation effort
5. Effort estimate (Low/Medium/High)

Output a JSON array:
[
    {
        "id": "M-001",
        "threat_id": "T-001",
        "title": "Concise mitigation title",
        "description": "What this mitigation does and why it matters",
        "implementation": "Specific implementation guidance with code/config examples:\n\n1. Step one...\n2. Step two...\n\nExample:\n```\ncode snippet\n```",
        "priority": "Critical|High|Medium|Low",
        "effort": "Low|Medium|High",
        "owasp_control": "V2.1.1 or similar ASVS reference",
        "nist_control": "AC-2 or similar NIST 800-53 control",
        "cis_control": "5.2 or similar CIS control"
    }
]

Guidelines:
- Every Critical/High threat MUST have a mitigation
- Prioritize mitigations by risk-to-effort ratio (high risk + low effort = top priority)
- Include specific security headers, configurations, code patterns
- Reference specific OWASP ASVS v4 controls where applicable
- Reference specific NIST 800-53 Rev 5 controls where applicable
- For authentication issues: specify protocol (OAuth 2.0, OpenID Connect, etc.)
- For encryption issues: specify algorithm and key length (AES-256-GCM, etc.)
- For input validation: specify validation approach (allowlists, parameterized queries, etc.)
- Output ONLY the JSON array, no markdown wrapping
"""


def mitigation_advisor_agent(state: dict, config: KarnaConfig | None = None) -> dict:
    """Vidura — Generate prioritized mitigations for identified threats.

    Args:
        state: Current KarnaState as dict.
        config: Karna configuration.

    Returns:
        Updated state dict with recommended mitigations.
    """
    agent_log("mitigation_advisor", "Consulting the scrolls of wisdom for mitigations...")

    if config is None:
        from karna.config import load_config
        config = load_config()

    karna_state = KarnaState(**state)

    if not karna_state.threats:
        warning("No threats identified — nothing to mitigate")
        return karna_state.model_dump()

    # Build threat context
    threat_lines = []
    for t in karna_state.threats:
        # Find the component name
        comp_name = t.affected_component
        for c in karna_state.components:
            if c.id == t.affected_component:
                comp_name = f"{c.name} ({c.technology})"
                break

        threat_lines.append(
            f"  [{t.id}] {t.title}\n"
            f"    Category: {t.category} | Risk: {t.risk_score}\n"
            f"    Component: {comp_name}\n"
            f"    Scenario: {t.attack_scenario[:200]}\n"
            f"    CWE: {t.cwe_id} ({t.cwe_name})\n"
            f"    MITRE: {t.mitre_technique_id} ({t.mitre_technique_name})"
        )

    threat_context = "\n\n".join(threat_lines)

    vuln_context = ""
    if karna_state.vulnerabilities:
        vuln_lines = []
        for v in karna_state.vulnerabilities:
            vuln_lines.append(
                f"  [{v.cve_id}] CVSS: {v.cvss_score} | {v.severity}\n"
                f"    {v.description[:200]}\n"
                f"    Affects: {v.affected_technology} | Exploit: {v.exploit_available}"
            )
        vuln_context = "\n\n--- KNOWN VULNERABILITIES ---\n" + "\n\n".join(vuln_lines)

    llm = ChatOllama(
        model=config.ollama.model,
        base_url=config.ollama.base_url,
        temperature=config.ollama.temperature,
        timeout=config.ollama.timeout,
    )

    messages = [
        SystemMessage(content=MITIGATION_SYSTEM_PROMPT),
        HumanMessage(
            content=(
                f"System: {karna_state.system_name}\n\n"
                f"--- THREATS TO MITIGATE ---\n{threat_context}"
                f"{vuln_context}\n\n"
                "Provide actionable mitigations for each threat."
            )
        ),
    ]

    try:
        agent_log("mitigation_advisor", "Generating remediation strategies...")
        response = llm.invoke(messages)
        text = response.content.strip()

        # Extract JSON
        if "```json" in text:
            start = text.index("```json") + 7
            end = text.index("```", start)
            text = text[start:end].strip()
        elif "```" in text:
            start = text.index("```") + 3
            end = text.index("```", start)
            text = text[start:end].strip()

        mitigation_dicts = json.loads(text)
        if isinstance(mitigation_dicts, dict):
            mitigation_dicts = mitigation_dicts.get("mitigations", [mitigation_dicts])

    except Exception as e:
        karna_state.errors.append(f"Vidura error: {e}")
        warning(f"Mitigation generation failed: {e}")
        karna_state.current_phase = "mitigation_error"
        return karna_state.model_dump()

    # Parse mitigations
    valid_threat_ids = {t.id for t in karna_state.threats}

    for i, mit_data in enumerate(mitigation_dicts):
        threat_id = mit_data.get("threat_id", "")
        if threat_id not in valid_threat_ids and karna_state.threats:
            # Assign to a threat sequentially if ID doesn't match
            threat_id = karna_state.threats[min(i, len(karna_state.threats) - 1)].id

        mitigation = Mitigation(
            id=mit_data.get("id", f"M-{i + 1:03d}"),
            threat_id=threat_id,
            title=mit_data.get("title", "Security Mitigation"),
            description=mit_data.get("description", ""),
            implementation=mit_data.get("implementation", ""),
            priority=mit_data.get("priority", "Medium"),
            effort=mit_data.get("effort", "Medium"),
            owasp_control=mit_data.get("owasp_control", ""),
            nist_control=mit_data.get("nist_control", ""),
            cis_control=mit_data.get("cis_control", ""),
        )
        karna_state.mitigations.append(mitigation)

    by_priority = {}
    for m in karna_state.mitigations:
        by_priority[m.priority] = by_priority.get(m.priority, 0) + 1

    priority_summary = ", ".join(f"{k}: {v}" for k, v in sorted(by_priority.items()))
    success(f"Generated {len(karna_state.mitigations)} mitigations [{priority_summary}]")

    karna_state.current_phase = "mitigation_complete"
    return karna_state.model_dump()
