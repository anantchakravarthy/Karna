"""Vyasa — The Report Generator Agent 📜

Generates comprehensive, beautifully formatted threat model reports.
Supports Rich CLI output and HTML reports.

Named after the legendary chronicler who composed the Mahabharata —
the one who documented the greatest epic for all of humanity.
"""

from __future__ import annotations

import html
from datetime import datetime, timezone
from pathlib import Path

from langchain_core.messages import SystemMessage, HumanMessage
from langchain_ollama import ChatOllama

from karna.config import KarnaConfig
from karna.state.models import KarnaState
from karna.utils import agent_log, success, warning, console


def _generate_dfd_mermaid(state: KarnaState) -> str:
    """Generate a Mermaid data flow diagram from the architecture."""
    lines = ["graph LR"]

    # Define component styles based on trust zone
    zone_styles = {
        "untrusted": "fill:#ff6b6b,color:#fff,stroke:#c0392b",
        "dmz": "fill:#f39c12,color:#fff,stroke:#d35400",
        "trusted": "fill:#2ecc71,color:#fff,stroke:#27ae60",
        "restricted": "fill:#9b59b6,color:#fff,stroke:#8e44ad",
    }

    type_shapes = {
        "database": "[({})]",
        "external_service": "(({}))>",
        "client_application": "([{}])",
        "api_gateway": "[/{}\\]",
    }

    # Add components
    for comp in state.components:
        label = f"{comp.name}"
        safe_id = comp.id.replace("-", "_").replace(" ", "_")

        # Choose shape based on type
        comp_type = str(comp.type) if isinstance(comp.type, str) else comp.type
        if comp_type == "database":
            lines.append(f"    {safe_id}[({label})]")
        elif comp_type in ("external_service", "client_application"):
            lines.append(f"    {safe_id}(({label}))")
        else:
            lines.append(f"    {safe_id}[{label}]")

    # Add data flows
    for flow in state.data_flows:
        src = flow.source.replace("-", "_").replace(" ", "_")
        dst = flow.destination.replace("-", "_").replace(" ", "_")
        label = flow.protocol
        if flow.data_type:
            label += f"\\n{flow.data_type}"

        if flow.encrypted:
            lines.append(f"    {src} -->|🔒 {label}| {dst}")
        else:
            lines.append(f"    {src} -.->|⚠️ {label}| {dst}")

    # Add trust boundary subgraphs
    for tb in state.trust_boundaries:
        safe_tb_id = tb.id.replace("-", "_").replace(" ", "_")
        zone_str = str(tb.zone) if isinstance(tb.zone, str) else tb.zone
        lines.append(f"    subgraph {safe_tb_id}[{tb.name}]")
        for comp_id in tb.components:
            safe_comp = comp_id.replace("-", "_").replace(" ", "_")
            lines.append(f"        {safe_comp}")
        lines.append("    end")

    # Style components by zone
    for comp in state.components:
        safe_id = comp.id.replace("-", "_").replace(" ", "_")
        zone_str = str(comp.trust_zone) if isinstance(comp.trust_zone, str) else comp.trust_zone
        if zone_str in zone_styles:
            lines.append(f"    style {safe_id} {zone_styles[zone_str]}")

    return "\n".join(lines)


def _generate_html_report(state: KarnaState) -> str:
    """Generate a comprehensive HTML threat model report."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    # Count statistics
    threat_counts = {}
    for t in state.threats:
        risk = t.risk_score if t.risk_score else "Medium"
        threat_counts[risk] = threat_counts.get(risk, 0) + 1

    critical_count = threat_counts.get("Critical", 0)
    high_count = threat_counts.get("High", 0)
    medium_count = threat_counts.get("Medium", 0)
    low_count = threat_counts.get("Low", 0)

    # Build threat rows
    threat_rows = ""
    severity_colors = {
        "Critical": "#e74c3c",
        "High": "#e67e22",
        "Medium": "#f1c40f",
        "Low": "#2ecc71",
        "Informational": "#3498db",
    }

    for t in state.threats:
        risk_color = severity_colors.get(t.risk_score, "#95a5a6")
        comp_name = t.affected_component
        for c in state.components:
            if c.id == t.affected_component:
                comp_name = c.name
                break

        mitre_link = ""
        if t.mitre_technique_id:
            mitre_url = f"https://attack.mitre.org/techniques/{t.mitre_technique_id.replace('.', '/')}/"
            mitre_link = f'<a href="{html.escape(mitre_url)}" target="_blank">{html.escape(t.mitre_technique_id)}</a>'

        cwe_link = ""
        if t.cwe_id:
            cwe_num = t.cwe_id.replace("CWE-", "")
            cwe_url = f"https://cwe.mitre.org/data/definitions/{cwe_num}.html"
            cwe_link = f'<a href="{html.escape(cwe_url)}" target="_blank">{html.escape(t.cwe_id)}</a>'

        threat_rows += f"""
        <tr>
            <td><strong>{html.escape(t.id)}</strong></td>
            <td><span class="badge" style="background:{risk_color}">{html.escape(t.risk_score)}</span></td>
            <td><span class="category-badge">{html.escape(str(t.category))}</span></td>
            <td><strong>{html.escape(t.title)}</strong><br><small>{html.escape(t.description[:150])}</small></td>
            <td>{html.escape(comp_name)}</td>
            <td>{mitre_link}</td>
            <td>{cwe_link}</td>
        </tr>"""

    # Build mitigation rows
    mitigation_rows = ""
    for m in state.mitigations:
        priority_color = severity_colors.get(m.priority, "#95a5a6")
        mitigation_rows += f"""
        <tr>
            <td><strong>{html.escape(m.id)}</strong></td>
            <td><span class="badge" style="background:{priority_color}">{html.escape(str(m.priority))}</span></td>
            <td>{html.escape(m.threat_id)}</td>
            <td><strong>{html.escape(m.title)}</strong><br><small>{html.escape(m.description[:200])}</small></td>
            <td>{html.escape(m.effort)}</td>
            <td>{html.escape(m.nist_control)}</td>
            <td>{html.escape(m.owasp_control)}</td>
        </tr>"""

    # Build vulnerability rows
    vuln_rows = ""
    for v in state.vulnerabilities:
        sev_color = severity_colors.get(v.severity, "#95a5a6")
        exploit_badge = "🔴 Yes" if v.exploit_available else "🟢 No"
        vuln_rows += f"""
        <tr>
            <td><strong>{html.escape(v.cve_id)}</strong></td>
            <td><span class="badge" style="background:{sev_color}">{v.cvss_score}</span></td>
            <td>{html.escape(str(v.severity))}</td>
            <td>{html.escape(v.description[:200])}</td>
            <td>{html.escape(v.affected_technology)}</td>
            <td>{exploit_badge}</td>
        </tr>"""

    # Component table
    component_rows = ""
    zone_colors = {
        "untrusted": "#e74c3c",
        "dmz": "#e67e22",
        "trusted": "#2ecc71",
        "restricted": "#9b59b6",
    }
    for c in state.components:
        zone_str = str(c.trust_zone) if isinstance(c.trust_zone, str) else c.trust_zone
        zone_color = zone_colors.get(zone_str, "#95a5a6")
        entry = "🎯" if c.entry_point else ""
        component_rows += f"""
        <tr>
            <td>{html.escape(c.id)}</td>
            <td><strong>{html.escape(c.name)}</strong> {entry}</td>
            <td>{html.escape(str(c.type))}</td>
            <td>{html.escape(c.technology)}</td>
            <td><span class="badge" style="background:{zone_color}">{zone_str}</span></td>
            <td>{html.escape(str(c.data_sensitivity))}</td>
        </tr>"""

    mermaid_code = html.escape(state.dfd_mermaid) if state.dfd_mermaid else ""

    report = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="X-Content-Type-Options" content="nosniff">
    <meta http-equiv="X-Frame-Options" content="DENY">
    <title>Karna Threat Model — {html.escape(state.system_name)}</title>
    <style>
        :root {{
            --bg-primary: #0a0a0f;
            --bg-secondary: #12121a;
            --bg-card: #1a1a2e;
            --text-primary: #e0e0e0;
            --text-secondary: #a0a0b0;
            --accent-red: #e74c3c;
            --accent-orange: #e67e22;
            --accent-gold: #f1c40f;
            --accent-green: #2ecc71;
            --accent-blue: #3498db;
            --accent-purple: #9b59b6;
            --border: #2a2a3e;
        }}
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            line-height: 1.6;
            padding: 2rem;
        }}
        .container {{ max-width: 1400px; margin: 0 auto; }}
        h1 {{
            font-size: 2.5rem;
            background: linear-gradient(135deg, var(--accent-red), var(--accent-orange));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin-bottom: 0.5rem;
        }}
        h2 {{
            color: var(--accent-blue);
            border-bottom: 2px solid var(--border);
            padding-bottom: 0.5rem;
            margin: 2rem 0 1rem;
        }}
        .subtitle {{ color: var(--text-secondary); font-size: 1.1rem; margin-bottom: 2rem; }}
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            margin: 1.5rem 0;
        }}
        .stat-card {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 1.5rem;
            text-align: center;
        }}
        .stat-card .number {{
            font-size: 2.5rem;
            font-weight: bold;
        }}
        .stat-card .label {{
            color: var(--text-secondary);
            font-size: 0.9rem;
            margin-top: 0.25rem;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 1rem 0;
            background: var(--bg-card);
            border-radius: 12px;
            overflow: hidden;
        }}
        th {{
            background: var(--bg-secondary);
            padding: 1rem;
            text-align: left;
            font-weight: 600;
            color: var(--accent-blue);
            border-bottom: 2px solid var(--border);
        }}
        td {{
            padding: 0.75rem 1rem;
            border-bottom: 1px solid var(--border);
            vertical-align: top;
        }}
        tr:hover {{ background: rgba(52, 152, 219, 0.05); }}
        .badge {{
            display: inline-block;
            padding: 0.25rem 0.75rem;
            border-radius: 20px;
            color: white;
            font-size: 0.8rem;
            font-weight: 600;
        }}
        .category-badge {{
            display: inline-block;
            padding: 0.2rem 0.6rem;
            border-radius: 6px;
            background: var(--bg-secondary);
            border: 1px solid var(--border);
            color: var(--text-secondary);
            font-size: 0.75rem;
        }}
        .executive-summary {{
            background: var(--bg-card);
            border-left: 4px solid var(--accent-red);
            padding: 1.5rem;
            border-radius: 0 12px 12px 0;
            margin: 1rem 0;
        }}
        .mermaid-container {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 2rem;
            margin: 1rem 0;
            overflow-x: auto;
        }}
        a {{ color: var(--accent-blue); text-decoration: none; }}
        a:hover {{ text-decoration: underline; }}
        small {{ color: var(--text-secondary); }}
        .footer {{
            margin-top: 3rem;
            padding-top: 1rem;
            border-top: 1px solid var(--border);
            color: var(--text-secondary);
            font-size: 0.9rem;
            text-align: center;
        }}
        .karna-ascii {{
            font-family: monospace;
            color: var(--accent-red);
            font-size: 0.6rem;
            line-height: 1.2;
            text-align: center;
            margin-bottom: 1rem;
        }}
        @media print {{
            body {{ background: white; color: black; }}
            .badge {{ border: 1px solid #333; }}
        }}
    </style>
</head>
<body>
<div class="container">
    <pre class="karna-ascii">
    ██╗  ██╗ █████╗ ██████╗ ███╗   ██╗ █████╗
    ██║ ██╔╝██╔══██╗██╔══██╗████╗  ██║██╔══██╗
    █████╔╝ ███████║██████╔╝██╔██╗ ██║███████║
    ██╔═██╗ ██╔══██║██╔══██╗██║╚██╗██║██╔══██║
    ██║  ██╗██║  ██║██║  ██║██║ ╚████║██║  ██║
    ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝
    </pre>

    <h1>⚔️ Threat Model Report</h1>
    <p class="subtitle">{html.escape(state.system_name)} — Generated {now}</p>

    <h2>📊 Executive Summary</h2>
    <div class="executive-summary">
        {html.escape(state.executive_summary) if state.executive_summary else html.escape(state.architecture_summary)}
    </div>

    <div class="stats-grid">
        <div class="stat-card">
            <div class="number" style="color:var(--accent-blue)">{len(state.components)}</div>
            <div class="label">Components</div>
        </div>
        <div class="stat-card">
            <div class="number" style="color:var(--accent-orange)">{len(state.threats)}</div>
            <div class="label">Threats</div>
        </div>
        <div class="stat-card">
            <div class="number" style="color:var(--accent-red)">{critical_count + high_count}</div>
            <div class="label">Critical/High</div>
        </div>
        <div class="stat-card">
            <div class="number" style="color:var(--accent-green)">{len(state.mitigations)}</div>
            <div class="label">Mitigations</div>
        </div>
        <div class="stat-card">
            <div class="number" style="color:var(--accent-purple)">{len(state.vulnerabilities)}</div>
            <div class="label">Known CVEs</div>
        </div>
    </div>

    <h2>🏗️ System Architecture</h2>
    <table>
        <thead><tr><th>ID</th><th>Component</th><th>Type</th><th>Technology</th><th>Trust Zone</th><th>Data Level</th></tr></thead>
        <tbody>{component_rows}</tbody>
    </table>

    {"<h2>📐 Data Flow Diagram</h2><div class='mermaid-container'><pre class='mermaid'>" + mermaid_code + "</pre></div>" if mermaid_code else ""}

    <h2>⚔️ Threat Analysis (STRIDE)</h2>
    <table>
        <thead><tr><th>ID</th><th>Risk</th><th>Category</th><th>Threat</th><th>Component</th><th>ATT&CK</th><th>CWE</th></tr></thead>
        <tbody>{threat_rows}</tbody>
    </table>

    {"<h2>🔍 Known Vulnerabilities</h2><table><thead><tr><th>CVE</th><th>CVSS</th><th>Severity</th><th>Description</th><th>Technology</th><th>Exploit</th></tr></thead><tbody>" + vuln_rows + "</tbody></table>" if vuln_rows else ""}

    <h2>🛡️ Recommended Mitigations</h2>
    <table>
        <thead><tr><th>ID</th><th>Priority</th><th>Threat</th><th>Mitigation</th><th>Effort</th><th>NIST</th><th>OWASP</th></tr></thead>
        <tbody>{mitigation_rows}</tbody>
    </table>

    <div class="footer">
        <p>Generated by <strong>Karna</strong> — Multi-Agent AI Threat Modeling System v0.1.0</p>
        <p>⚔️ Unmatched in skill. Unwavering in duty. Relentless in protection. ⚔️</p>
    </div>
</div>
<script src="https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.min.js"></script>
<script>mermaid.initialize({{ startOnLoad: true, theme: 'dark' }});</script>
</body>
</html>"""

    return report


def _print_cli_report(state: KarnaState) -> None:
    """Print a Rich CLI report to the terminal."""
    from rich.table import Table
    from rich.panel import Panel
    from rich.columns import Columns
    from rich.text import Text

    # Header
    console.print("\n")
    console.print(Panel.fit(
        f"[bold bright_red]⚔️  KARNA THREAT MODEL: {state.system_name}  ⚔️[/bold bright_red]",
        border_style="bright_red",
    ))

    # Executive Summary
    summary_text = state.executive_summary or state.architecture_summary
    if summary_text:
        console.print(Panel(
            summary_text,
            title="[bold cyan]📊 Executive Summary[/bold cyan]",
            border_style="cyan",
            padding=(1, 2),
        ))

    # Statistics
    threat_counts = {}
    for t in state.threats:
        risk = t.risk_score if t.risk_score else "Medium"
        threat_counts[risk] = threat_counts.get(risk, 0) + 1

    stats = Table(show_header=False, box=None, padding=(0, 2))
    stats.add_row(
        f"[bold blue]{len(state.components)}[/bold blue] Components",
        f"[bold yellow]{len(state.threats)}[/bold yellow] Threats",
        f"[bold red]{threat_counts.get('Critical', 0) + threat_counts.get('High', 0)}[/bold red] Critical/High",
        f"[bold green]{len(state.mitigations)}[/bold green] Mitigations",
        f"[bold magenta]{len(state.vulnerabilities)}[/bold magenta] CVEs",
    )
    console.print(Panel(stats, title="[bold]Statistics[/bold]", border_style="dim"))

    # Components table
    comp_table = Table(title="🏗️ System Components", border_style="blue")
    comp_table.add_column("ID", style="dim")
    comp_table.add_column("Name", style="bold")
    comp_table.add_column("Type")
    comp_table.add_column("Technology", style="cyan")
    comp_table.add_column("Zone")
    comp_table.add_column("Data")

    zone_styles_map = {
        "untrusted": "red", "dmz": "yellow",
        "trusted": "green", "restricted": "magenta",
    }

    for c in state.components:
        zone_str = str(c.trust_zone) if isinstance(c.trust_zone, str) else c.trust_zone
        zone_style = zone_styles_map.get(zone_str, "white")
        entry = " 🎯" if c.entry_point else ""
        comp_table.add_row(
            c.id, f"{c.name}{entry}", str(c.type),
            c.technology, f"[{zone_style}]{zone_str}[/{zone_style}]",
            str(c.data_sensitivity),
        )
    console.print(comp_table)

    # Threats table
    threat_table = Table(title="⚔️ Threat Analysis (STRIDE)", border_style="red")
    threat_table.add_column("ID", style="dim")
    threat_table.add_column("Risk")
    threat_table.add_column("Category")
    threat_table.add_column("Threat", max_width=40)
    threat_table.add_column("Component")
    threat_table.add_column("ATT&CK", style="dim")
    threat_table.add_column("CWE", style="dim")

    risk_styles = {
        "Critical": "bold white on red",
        "High": "bold red",
        "Medium": "bold yellow",
        "Low": "bold green",
    }

    for t in state.threats:
        risk_style = risk_styles.get(t.risk_score, "white")
        comp_name = t.affected_component
        for c in state.components:
            if c.id == t.affected_component:
                comp_name = c.name
                break
        threat_table.add_row(
            t.id, f"[{risk_style}]{t.risk_score}[/{risk_style}]",
            str(t.category), t.title, comp_name,
            t.mitre_technique_id, t.cwe_id,
        )
    console.print(threat_table)

    # Vulnerabilities table
    if state.vulnerabilities:
        vuln_table = Table(title="🔍 Known Vulnerabilities", border_style="magenta")
        vuln_table.add_column("CVE", style="bold")
        vuln_table.add_column("CVSS")
        vuln_table.add_column("Severity")
        vuln_table.add_column("Description", max_width=50)
        vuln_table.add_column("Exploit")

        for v in state.vulnerabilities:
            sev_style = risk_styles.get(v.severity, "white")
            exploit = "🔴 Yes" if v.exploit_available else "🟢 No"
            vuln_table.add_row(
                v.cve_id, f"{v.cvss_score}",
                f"[{sev_style}]{v.severity}[/{sev_style}]",
                v.description[:100], exploit,
            )
        console.print(vuln_table)

    # Mitigations table
    mit_table = Table(title="🛡️ Recommended Mitigations", border_style="green")
    mit_table.add_column("ID", style="dim")
    mit_table.add_column("Priority")
    mit_table.add_column("Threat")
    mit_table.add_column("Mitigation", max_width=40)
    mit_table.add_column("Effort")
    mit_table.add_column("NIST", style="dim")

    for m in state.mitigations:
        pri_style = risk_styles.get(str(m.priority), "white")
        mit_table.add_row(
            m.id, f"[{pri_style}]{m.priority}[/{pri_style}]",
            m.threat_id, m.title, m.effort, m.nist_control,
        )
    console.print(mit_table)

    console.print(
        "\n  [dim]⚔️ Generated by Karna — Multi-Agent AI Threat Modeling System ⚔️[/dim]\n"
    )


def report_generator_agent(state: dict, config: KarnaConfig | None = None) -> dict:
    """Vyasa — Generate threat model reports in multiple formats.

    Args:
        state: Current KarnaState as dict.
        config: Karna configuration.

    Returns:
        Updated state dict with generated reports.
    """
    agent_log("report_generator", "Chronicling the findings into reports...")

    if config is None:
        from karna.config import load_config
        config = load_config()

    karna_state = KarnaState(**state)

    # Generate executive summary via LLM
    if not karna_state.executive_summary and karna_state.threats:
        try:
            llm = ChatOllama(
                model=config.ollama.model,
                base_url=config.ollama.base_url,
                temperature=config.ollama.temperature,
                timeout=config.ollama.timeout,
            )

            threat_summary = f"{len(karna_state.threats)} threats identified"
            critical_high = sum(
                1 for t in karna_state.threats
                if t.risk_score in ("Critical", "High")
            )

            summary_prompt = (
                f"System: {karna_state.system_name}\n"
                f"Architecture: {karna_state.architecture_summary}\n"
                f"Total threats: {len(karna_state.threats)}\n"
                f"Critical/High threats: {critical_high}\n"
                f"Vulnerabilities found: {len(karna_state.vulnerabilities)}\n"
                f"Mitigations recommended: {len(karna_state.mitigations)}\n\n"
                "Write a concise 3-4 sentence executive summary of this threat model. "
                "Include the overall risk posture, the most critical findings, and "
                "the recommended priority actions. Write for a CISO audience. "
                "Output ONLY the summary text."
            )

            messages = [
                SystemMessage(content="You are a senior security consultant writing an executive summary."),
                HumanMessage(content=summary_prompt),
            ]
            response = llm.invoke(messages)
            karna_state.executive_summary = response.content.strip()
        except Exception as e:
            warning(f"Could not generate executive summary: {e}")
            karna_state.executive_summary = (
                f"Threat model analysis of {karna_state.system_name} identified "
                f"{len(karna_state.threats)} security threats across "
                f"{len(karna_state.components)} components."
            )

    # Generate DFD
    agent_log("report_generator", "Generating data flow diagram...")
    karna_state.dfd_mermaid = _generate_dfd_mermaid(karna_state)

    # Generate risk summary statistics
    karna_state.risk_summary = {
        "total_components": len(karna_state.components),
        "total_threats": len(karna_state.threats),
        "total_vulnerabilities": len(karna_state.vulnerabilities),
        "total_mitigations": len(karna_state.mitigations),
        "critical_threats": sum(1 for t in karna_state.threats if t.risk_score == "Critical"),
        "high_threats": sum(1 for t in karna_state.threats if t.risk_score == "High"),
        "medium_threats": sum(1 for t in karna_state.threats if t.risk_score == "Medium"),
        "low_threats": sum(1 for t in karna_state.threats if t.risk_score == "Low"),
    }

    # Print CLI report
    if config.output.cli_report:
        _print_cli_report(karna_state)

    # Generate HTML report
    if config.output.html_report:
        agent_log("report_generator", "Generating HTML report...")
        karna_state.report_html = _generate_html_report(karna_state)

        # Save HTML report
        output_dir = Path(config.output.output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        safe_name = "".join(
            c if c.isalnum() or c in "-_" else "_"
            for c in karna_state.system_name
        ).lower()
        report_path = output_dir / f"karna_threat_model_{safe_name}.html"
        report_path.write_text(karna_state.report_html, encoding="utf-8")
        success(f"HTML report saved to: {report_path}")

    karna_state.current_phase = "report_complete"
    success("Report generation complete! ⚔️")
    return karna_state.model_dump()
