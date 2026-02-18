"""Karna Utilities — Logging and display helpers."""

from __future__ import annotations

from rich.console import Console
from rich.theme import Theme

# Karna custom theme — warrior aesthetic
KARNA_THEME = Theme({
    "karna.title": "bold bright_red",
    "karna.agent": "bold cyan",
    "karna.success": "bold green",
    "karna.warning": "bold yellow",
    "karna.error": "bold red",
    "karna.info": "dim white",
    "karna.threat.critical": "bold white on red",
    "karna.threat.high": "bold red",
    "karna.threat.medium": "bold yellow",
    "karna.threat.low": "bold green",
    "karna.threat.info": "dim cyan",
    "karna.component": "bold magenta",
    "karna.flow": "bold blue",
})

console = Console(theme=KARNA_THEME)

# ASCII Art Banner
KARNA_BANNER = r"""
[bright_red]
    ██╗  ██╗ █████╗ ██████╗ ███╗   ██╗ █████╗
    ██║ ██╔╝██╔══██╗██╔══██╗████╗  ██║██╔══██╗
    █████╔╝ ███████║██████╔╝██╔██╗ ██║███████║
    ██╔═██╗ ██╔══██║██╔══██╗██║╚██╗██║██╔══██║
    ██║  ██╗██║  ██║██║  ██║██║ ╚████║██║  ██║
    ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝
[/bright_red]
[dim white]    ⚔️  Multi-Agent AI Threat Modeling System  ⚔️[/dim white]
[dim cyan]    Unmatched in skill. Unwavering in duty.[/dim cyan]
[dim yellow]    Relentless in protecting what matters.[/dim yellow]
"""

AGENT_NAMES = {
    "orchestrator": ("🎭", "Sutradhara", "The Orchestrator"),
    "architect": ("🏗️", "Vishwakarma", "The Divine Architect"),
    "threat_analyst": ("⚔️", "Shakuni", "The Strategist"),
    "vuln_researcher": ("📡", "Narada", "The All-Knowing Messenger"),
    "mitigation_advisor": ("🛡️", "Vidura", "The Wise Counselor"),
    "report_generator": ("📜", "Vyasa", "The Chronicler"),
}


def print_banner() -> None:
    """Display the Karna ASCII art banner."""
    console.print(KARNA_BANNER)


def agent_log(agent_key: str, message: str) -> None:
    """Print a formatted agent message."""
    if agent_key in AGENT_NAMES:
        emoji, name, title = AGENT_NAMES[agent_key]
        console.print(
            f"\n  {emoji} [karna.agent]{name}[/karna.agent] "
            f"[karna.info]({title})[/karna.info]: {message}"
        )
    else:
        console.print(f"  [karna.info]{message}[/karna.info]")


def success(message: str) -> None:
    """Print a success message."""
    console.print(f"  ✅ [karna.success]{message}[/karna.success]")


def warning(message: str) -> None:
    """Print a warning message."""
    console.print(f"  ⚠️  [karna.warning]{message}[/karna.warning]")


def error(message: str) -> None:
    """Print an error message."""
    console.print(f"  ❌ [karna.error]{message}[/karna.error]")


def info(message: str) -> None:
    """Print an info message."""
    console.print(f"  ℹ️  [karna.info]{message}[/karna.info]")
