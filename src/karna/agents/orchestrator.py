"""Sutradhara — The Orchestrator 🎭

The master conductor who coordinates all agents through a LangGraph
state graph. Manages the workflow, handles human-in-the-loop
checkpoints, and ensures each agent receives the right context.

Named after the stage director in Sanskrit drama —
the one who controls the flow of the entire performance.
"""

from __future__ import annotations

from typing import Any

from langgraph.graph import StateGraph, END, START

from karna.config import KarnaConfig, load_config
from karna.state.models import KarnaState
from karna.agents.architect import architect_agent
from karna.agents.threat_analyst import threat_analyst_agent
from karna.agents.vuln_researcher import vuln_researcher_agent
from karna.agents.mitigation_advisor import mitigation_advisor_agent
from karna.agents.report_generator import report_generator_agent
from karna.utils import agent_log, success, warning, console, print_banner


def _should_continue_after_architecture(state: dict) -> str:
    """Decide whether to continue after architecture decomposition."""
    karna_state = KarnaState(**state)
    if karna_state.errors and "architecture" in " ".join(karna_state.errors).lower():
        return "error_handler"
    if not karna_state.components:
        return "error_handler"
    return "threat_analyst"


def _should_continue_after_threats(state: dict) -> str:
    """Decide whether to continue after threat analysis."""
    karna_state = KarnaState(**state)
    if not karna_state.threats:
        warning("No threats identified — skipping vulnerability research")
        return "report_generator"
    return "vuln_researcher"


def _should_continue_after_vulns(state: dict) -> str:
    """Decide whether to continue after vulnerability research."""
    return "mitigation_advisor"


def _error_handler(state: dict) -> dict:
    """Handle errors in the pipeline gracefully."""
    karna_state = KarnaState(**state)
    warning(f"Pipeline errors: {'; '.join(karna_state.errors)}")
    karna_state.current_phase = "error"
    return karna_state.model_dump()


def _create_agent_wrapper(agent_fn: Any, config: KarnaConfig) -> Any:
    """Create an agent function that receives config via closure."""
    def wrapped(state: dict) -> dict:
        return agent_fn(state, config=config)
    return wrapped


def build_karna_graph(config: KarnaConfig | None = None) -> StateGraph:
    """Build the Karna multi-agent LangGraph workflow.

    The graph flows:
        START → architect → threat_analyst → vuln_researcher
              → mitigation_advisor → report_generator → END

    With conditional edges for error handling and phase skipping.

    Args:
        config: Karna configuration. Defaults to load_config().

    Returns:
        Compiled LangGraph StateGraph ready for execution.
    """
    if config is None:
        config = load_config()

    # Create the state graph
    workflow = StateGraph(dict)

    # Add agent nodes (each wrapped with config)
    workflow.add_node("architect", _create_agent_wrapper(architect_agent, config))
    workflow.add_node("threat_analyst", _create_agent_wrapper(threat_analyst_agent, config))
    workflow.add_node("vuln_researcher", _create_agent_wrapper(vuln_researcher_agent, config))
    workflow.add_node("mitigation_advisor", _create_agent_wrapper(mitigation_advisor_agent, config))
    workflow.add_node("report_generator", _create_agent_wrapper(report_generator_agent, config))
    workflow.add_node("error_handler", _error_handler)

    # Define edges
    workflow.add_edge(START, "architect")

    # Conditional routing after architecture
    workflow.add_conditional_edges(
        "architect",
        _should_continue_after_architecture,
        {
            "threat_analyst": "threat_analyst",
            "error_handler": "error_handler",
        },
    )

    # Conditional routing after threat analysis
    workflow.add_conditional_edges(
        "threat_analyst",
        _should_continue_after_threats,
        {
            "vuln_researcher": "vuln_researcher",
            "report_generator": "report_generator",
        },
    )

    # Linear flow for remaining agents
    workflow.add_edge("vuln_researcher", "mitigation_advisor")
    workflow.add_edge("mitigation_advisor", "report_generator")
    workflow.add_edge("report_generator", END)
    workflow.add_edge("error_handler", END)

    return workflow.compile()


def run_karna(
    state: KarnaState,
    config: KarnaConfig | None = None,
    interactive: bool = True,
) -> KarnaState:
    """Run the full Karna threat modeling pipeline.

    Args:
        state: Initial KarnaState with system description.
        config: Configuration. Defaults to load_config().
        interactive: Whether to pause for user review at checkpoints.

    Returns:
        Final KarnaState with all analysis results.
    """
    if config is None:
        config = load_config()

    print_banner()
    agent_log("orchestrator", f"Initiating threat model for: {state.system_name or 'System'}")
    agent_log("orchestrator", f"Using model: {config.ollama.model} @ {config.ollama.base_url}")

    # Build the graph
    graph = build_karna_graph(config)

    # Run the pipeline
    initial_state = state.model_dump()

    agent_log("orchestrator", "Deploying all agents...")
    console.print()

    try:
        final_state_dict = graph.invoke(initial_state)
    except Exception as e:
        warning(f"Pipeline execution failed: {e}")
        state.errors.append(f"Sutradhara: Pipeline failed — {e}")
        state.current_phase = "failed"
        return state

    final_state = KarnaState(**final_state_dict)

    # Print completion summary
    console.print()
    agent_log(
        "orchestrator",
        f"Mission complete! "
        f"[{len(final_state.components)} components | "
        f"{len(final_state.threats)} threats | "
        f"{len(final_state.vulnerabilities)} CVEs | "
        f"{len(final_state.mitigations)} mitigations]",
    )

    if final_state.errors:
        for err in final_state.errors:
            warning(f"Note: {err}")

    success("Karna has completed the threat analysis. ⚔️")
    return final_state
