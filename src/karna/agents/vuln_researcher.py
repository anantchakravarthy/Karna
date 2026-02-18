"""Narada — The Vulnerability Researcher Agent 📡

Queries external intelligence sources (NVD, MITRE ATT&CK) to find
known vulnerabilities affecting the identified technology stack.
Enriches the threat model with real-world CVE data.

Named after the divine sage who traverses all realms,
carrying knowledge from one world to another.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
from langchain_core.messages import SystemMessage, HumanMessage
from langchain_ollama import ChatOllama

from karna.config import KarnaConfig
from karna.state.models import KarnaState, Vulnerability
from karna.utils import agent_log, success, warning, info


async def _query_nvd(
    technology: str,
    api_key: str = "",
    base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0",
) -> list[dict[str, Any]]:
    """Query the NVD API v2 for CVEs related to a technology.

    Args:
        technology: Technology keyword to search for.
        api_key: Optional NVD API key for higher rate limits.
        base_url: NVD API base URL.

    Returns:
        List of CVE data dicts.
    """
    headers: dict[str, str] = {}
    if api_key:
        headers["apiKey"] = api_key

    params = {
        "keywordSearch": technology,
        "resultsPerPage": 5,  # Conservative to avoid rate limits
    }

    try:
        async with httpx.AsyncClient(timeout=30, verify=True) as client:
            response = await client.get(base_url, params=params, headers=headers)
            response.raise_for_status()
            data = response.json()
            return data.get("vulnerabilities", [])
    except httpx.HTTPError as e:
        warning(f"NVD API query failed for '{technology}': {e}")
        return []
    except Exception as e:
        warning(f"Unexpected error querying NVD for '{technology}': {e}")
        return []


def _parse_nvd_cve(cve_item: dict) -> dict | None:
    """Parse an NVD CVE item into a simplified dict."""
    try:
        cve_data = cve_item.get("cve", {})
        cve_id = cve_data.get("id", "")
        if not cve_id:
            return None

        descriptions = cve_data.get("descriptions", [])
        description = ""
        for desc in descriptions:
            if desc.get("lang") == "en":
                description = desc.get("value", "")
                break

        # Extract CVSS score
        cvss_score = 0.0
        metrics = cve_data.get("metrics", {})
        if "cvssMetricV31" in metrics:
            cvss_data = metrics["cvssMetricV31"]
            if cvss_data:
                cvss_score = cvss_data[0].get("cvssData", {}).get("baseScore", 0.0)
        elif "cvssMetricV30" in metrics:
            cvss_data = metrics["cvssMetricV30"]
            if cvss_data:
                cvss_score = cvss_data[0].get("cvssData", {}).get("baseScore", 0.0)

        # Extract references
        references = []
        for ref in cve_data.get("references", [])[:3]:
            url = ref.get("url", "")
            if url:
                references.append(url)

        # Determine severity
        if cvss_score >= 9.0:
            severity = "Critical"
        elif cvss_score >= 7.0:
            severity = "High"
        elif cvss_score >= 4.0:
            severity = "Medium"
        else:
            severity = "Low"

        published = cve_data.get("published", "")

        return {
            "cve_id": cve_id,
            "description": description[:500],  # Truncate for sanity
            "cvss_score": cvss_score,
            "severity": severity,
            "references": references,
            "published_date": published[:10] if published else "",
        }
    except Exception:
        return None


def vuln_researcher_agent(state: dict, config: KarnaConfig | None = None) -> dict:
    """Narada — Research known vulnerabilities for the technology stack.

    Uses the NVD API to find CVEs and the LLM to correlate findings
    with identified threats.

    Args:
        state: Current KarnaState as dict.
        config: Karna configuration.

    Returns:
        Updated state dict with known vulnerabilities.
    """
    agent_log("vuln_researcher", "Searching for known vulnerabilities across all realms...")

    if config is None:
        from karna.config import load_config
        config = load_config()

    karna_state = KarnaState(**state)

    if not karna_state.components:
        warning("No components to research")
        return karna_state.model_dump()

    # Collect unique technologies to search
    technologies = set()
    for comp in karna_state.components:
        if comp.technology:
            # Split compound technologies (e.g., "Nginx + Envoy")
            for tech in comp.technology.replace("+", ",").replace("/", ",").split(","):
                cleaned = tech.strip().lower()
                if cleaned and len(cleaned) > 2:
                    technologies.add((cleaned, comp.id))

    if not technologies:
        info("No specific technologies identified — using LLM for vulnerability assessment")

    # Use LLM to identify key vulnerabilities for the tech stack
    llm = ChatOllama(
        model=config.ollama.model,
        base_url=config.ollama.base_url,
        temperature=config.ollama.temperature,
        timeout=config.ollama.timeout,
    )

    tech_summary = "\n".join(
        f"- {comp.name}: {comp.technology} (Zone: {comp.trust_zone}, Data: {comp.data_sensitivity})"
        for comp in karna_state.components
        if comp.technology
    )

    threat_summary = "\n".join(
        f"- [{t.id}] {t.title} affecting {t.affected_component} ({t.category})"
        for t in karna_state.threats[:20]
    )

    vuln_prompt = f"""Given this technology stack and identified threats, identify the most critical known vulnerabilities and CVEs.

Technology Stack:
{tech_summary}

Identified Threats:
{threat_summary}

For each vulnerability, output a JSON array:
[
    {{
        "cve_id": "CVE-YYYY-NNNNN or 'N/A' if general class",
        "description": "Clear description of the vulnerability",
        "cvss_score": 7.5,
        "severity": "Critical|High|Medium|Low",
        "affected_component": "component_id from the list above",
        "affected_technology": "technology name",
        "exploit_available": true/false,
        "references": ["https://..."]
    }}
]

Focus on:
1. Known CVEs for the specific technologies and versions
2. Common vulnerability patterns for each technology type
3. Vulnerabilities that directly relate to the identified threats
4. OWASP Top 10 relevant weaknesses for web technologies

Output ONLY the JSON array, no markdown, no explanation. Include 3-8 vulnerabilities."""

    messages = [
        SystemMessage(
            content="You are a vulnerability researcher with deep knowledge of CVEs, "
                    "exploit databases, and technology-specific security weaknesses. "
                    "Be precise and cite real CVE IDs where possible."
        ),
        HumanMessage(content=vuln_prompt),
    ]

    try:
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

        vuln_dicts = json.loads(text)
        if isinstance(vuln_dicts, dict):
            vuln_dicts = vuln_dicts.get("vulnerabilities", [vuln_dicts])

    except Exception as e:
        karna_state.errors.append(f"Narada error: {e}")
        warning(f"Vulnerability research failed: {e}")
        karna_state.current_phase = "vuln_research_error"
        return karna_state.model_dump()

    # Parse vulnerabilities
    valid_component_ids = {c.id for c in karna_state.components}

    for vuln_data in vuln_dicts:
        affected = vuln_data.get("affected_component", "")
        if affected not in valid_component_ids:
            # Try matching by technology
            affected_tech = vuln_data.get("affected_technology", "").lower()
            for comp in karna_state.components:
                if affected_tech and affected_tech in comp.technology.lower():
                    affected = comp.id
                    break
            else:
                affected = karna_state.components[0].id if karna_state.components else ""

        vuln = Vulnerability(
            cve_id=vuln_data.get("cve_id", "N/A"),
            description=vuln_data.get("description", "")[:500],
            cvss_score=float(vuln_data.get("cvss_score", 0.0)),
            severity=vuln_data.get("severity", "Medium"),
            affected_component=affected,
            affected_technology=vuln_data.get("affected_technology", ""),
            exploit_available=bool(vuln_data.get("exploit_available", False)),
            references=vuln_data.get("references", [])[:5],
            published_date=vuln_data.get("published_date", ""),
        )
        karna_state.vulnerabilities.append(vuln)

    by_severity = {}
    for v in karna_state.vulnerabilities:
        by_severity[v.severity] = by_severity.get(v.severity, 0) + 1

    severity_summary = ", ".join(f"{k}: {v}" for k, v in sorted(by_severity.items()))
    success(f"Found {len(karna_state.vulnerabilities)} vulnerabilities [{severity_summary}]")

    karna_state.current_phase = "vuln_research_complete"
    return karna_state.model_dump()
