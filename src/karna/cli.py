"""Karna CLI — Command-line interface for the threat modeling system.

Usage:
    karna analyze --file system.yaml         # YAML input
    karna analyze --text "My system has..."  # Free-text input
    karna analyze --interactive              # Interactive mode
    karna example                             # Show example YAML
    karna version                             # Show version
"""

from __future__ import annotations

from pathlib import Path

import typer
from rich.panel import Panel
from rich.prompt import Prompt, Confirm

from karna import __version__
from karna.config import load_config
from karna.utils import console, print_banner, success, error, info, warning


app = typer.Typer(
    name="karna",
    help="⚔️ Karna — Multi-Agent AI Threat Modeling System",
    no_args_is_help=True,
    rich_markup_mode="rich",
)


@app.command()
def analyze(
    file: str = typer.Option(
        None, "--file", "-f",
        help="Path to YAML system description file",
    ),
    text: str = typer.Option(
        None, "--text", "-t",
        help="Free-text system description",
    ),
    interactive: bool = typer.Option(
        True, "--interactive/--no-interactive", "-i/-I",
        help="Enable interactive mode with review checkpoints",
    ),
    model: str = typer.Option(
        None, "--model", "-m",
        help="Ollama model to use (overrides config)",
    ),
    output_dir: str = typer.Option(
        "./output", "--output", "-o",
        help="Output directory for reports",
    ),
    verbose: bool = typer.Option(
        False, "--verbose", "-v",
        help="Enable verbose logging",
    ),
) -> None:
    """⚔️ Analyze a system's threat model using multi-agent AI."""
    print_banner()

    # Load config
    config = load_config()
    config.verbose = verbose
    config.interactive = interactive
    config.output.output_dir = output_dir

    if model:
        config.ollama.model = model

    # Determine input
    from karna.state.models import KarnaState

    state: KarnaState | None = None

    if file:
        # YAML input
        path = Path(file)
        if not path.exists():
            error(f"File not found: {file}")
            raise typer.Exit(1)

        info(f"Loading YAML system model from: {path}")
        from karna.parsers.yaml_parser import parse_yaml_input
        try:
            state = parse_yaml_input(path)
        except ValueError as e:
            error(f"Failed to parse YAML: {e}")
            raise typer.Exit(1)

    elif text:
        # Free-text input
        from karna.parsers.text_parser import parse_text_input
        try:
            state = parse_text_input(text)
        except ValueError as e:
            error(f"Invalid input: {e}")
            raise typer.Exit(1)

    elif interactive:
        # Interactive mode
        console.print(Panel(
            "[bold cyan]Welcome to Karna Interactive Mode![/bold cyan]\n\n"
            "Describe your system architecture and I will identify threats,\n"
            "vulnerabilities, and recommend mitigations.\n\n"
            "[dim]You can describe your system in plain English or paste YAML.[/dim]",
            border_style="cyan",
            padding=(1, 2),
        ))

        # Ask for input method
        input_method = Prompt.ask(
            "\n  How would you like to describe your system?",
            choices=["text", "yaml-file"],
            default="text",
        )

        if input_method == "yaml-file":
            filepath = Prompt.ask("  Path to YAML file")
            path = Path(filepath)
            if not path.exists():
                error(f"File not found: {filepath}")
                raise typer.Exit(1)

            from karna.parsers.yaml_parser import parse_yaml_input
            try:
                state = parse_yaml_input(path)
            except ValueError as e:
                error(f"Failed to parse YAML: {e}")
                raise typer.Exit(1)
        else:
            console.print(
                "\n  [dim]Describe your system architecture below. "
                "Include components, technologies,\n"
                "  data flows, and any security concerns. "
                "Press Enter twice when done.[/dim]\n"
            )

            lines: list[str] = []
            empty_count = 0
            while True:
                try:
                    line = input("  > ")
                    if not line.strip():
                        empty_count += 1
                        if empty_count >= 2:
                            break
                    else:
                        empty_count = 0
                    lines.append(line)
                except (EOFError, KeyboardInterrupt):
                    break

            description = "\n".join(lines).strip()
            if not description:
                error("No description provided")
                raise typer.Exit(1)

            # Ask for system name
            system_name = Prompt.ask(
                "\n  System name",
                default="My System",
            )

            from karna.parsers.text_parser import parse_text_input
            state = parse_text_input(description)
            state.system_name = system_name

    else:
        error("Please provide input with --file, --text, or --interactive")
        raise typer.Exit(1)

    if state is None:
        error("Failed to create initial state")
        raise typer.Exit(1)

    # Run the analysis pipeline
    from karna.agents.orchestrator import run_karna

    try:
        final_state = run_karna(state, config=config, interactive=interactive)
    except Exception as e:
        error(f"Analysis failed: {e}")
        if verbose:
            console.print_exception()
        raise typer.Exit(1)

    # Report results
    if final_state.errors:
        warning(f"Completed with {len(final_state.errors)} warning(s)")

    success("Analysis complete! Check the output directory for reports.")


@app.command()
def example() -> None:
    """📋 Show an example YAML system description."""
    example_yaml = """# Karna Example — E-Commerce Platform Threat Model
# Save this as system.yaml and run: karna analyze --file system.yaml

system:
  name: "ShopSecure E-Commerce Platform"
  description: >
    A modern e-commerce platform with a React SPA frontend,
    Node.js API gateway, Python microservices, PostgreSQL database,
    Redis cache, and Stripe payment integration.

components:
  - id: spa_frontend
    name: React SPA Frontend
    type: web_application
    technology: React 18 + TypeScript
    trust_zone: untrusted
    data_sensitivity: public
    entry_point: true
    description: Single-page app served via CDN

  - id: api_gateway
    name: API Gateway
    type: api_gateway
    technology: "Node.js + Express"
    trust_zone: dmz
    data_sensitivity: confidential
    entry_point: true
    description: Central API gateway with rate limiting and JWT validation

  - id: auth_service
    name: Authentication Service
    type: microservice
    technology: "Python + FastAPI"
    trust_zone: trusted
    data_sensitivity: restricted
    description: Handles user auth, JWT issuance, OAuth2 flows

  - id: product_service
    name: Product Catalog Service
    type: microservice
    technology: "Python + Django"
    trust_zone: trusted
    data_sensitivity: internal
    description: Product CRUD and search functionality

  - id: payment_service
    name: Payment Processing Service
    type: microservice
    technology: "Python + FastAPI"
    trust_zone: restricted
    data_sensitivity: restricted
    description: Handles Stripe integration, PCI DSS scope

  - id: postgres_db
    name: PostgreSQL Database
    type: database
    technology: "PostgreSQL 16"
    trust_zone: restricted
    data_sensitivity: restricted
    description: Primary data store for users, orders, products

  - id: redis_cache
    name: Redis Cache
    type: cache
    technology: "Redis 7"
    trust_zone: trusted
    data_sensitivity: confidential
    description: Session store and query cache

  - id: stripe_api
    name: Stripe Payment API
    type: external_service
    technology: "Stripe API v2024"
    trust_zone: untrusted
    data_sensitivity: restricted
    description: Third-party payment processor

data_flows:
  - id: flow_spa_to_api
    from: spa_frontend
    to: api_gateway
    protocol: HTTPS
    data: "API requests, JWT tokens"
    authenticated: true
    encrypted: true

  - id: flow_api_to_auth
    from: api_gateway
    to: auth_service
    protocol: gRPC
    data: "Auth tokens, user credentials"
    authenticated: true
    encrypted: true

  - id: flow_api_to_products
    from: api_gateway
    to: product_service
    protocol: HTTP
    data: "Product queries"
    authenticated: true
    encrypted: false

  - id: flow_api_to_payments
    from: api_gateway
    to: payment_service
    protocol: gRPC
    data: "Payment intents, card tokens"
    authenticated: true
    encrypted: true

  - id: flow_payment_to_stripe
    from: payment_service
    to: stripe_api
    protocol: HTTPS
    data: "Tokenized card data"
    authenticated: true
    encrypted: true

  - id: flow_services_to_db
    from: auth_service
    to: postgres_db
    protocol: TCP
    data: "SQL queries, user data, orders"
    authenticated: true
    encrypted: true

  - id: flow_services_to_redis
    from: api_gateway
    to: redis_cache
    protocol: TCP
    data: "Session data, cached queries"
    authenticated: false
    encrypted: false

trust_boundaries:
  - id: tb_external
    name: External / Internet
    zone: untrusted
    components: [spa_frontend, stripe_api]

  - id: tb_dmz
    name: DMZ / Edge Network
    zone: dmz
    components: [api_gateway]

  - id: tb_internal
    name: Internal Services Network
    zone: trusted
    components: [auth_service, product_service, redis_cache]

  - id: tb_restricted
    name: Restricted Data Zone
    zone: restricted
    components: [payment_service, postgres_db]
"""
    console.print(Panel(
        example_yaml,
        title="[bold cyan]📋 Example YAML System Description[/bold cyan]",
        border_style="cyan",
        padding=(1, 2),
    ))
    console.print(
        "\n  [dim]Save this to a file and run:[/dim] "
        "[bold]karna analyze --file system.yaml[/bold]\n"
    )


@app.command()
def version() -> None:
    """📦 Show Karna version."""
    print_banner()
    console.print(f"  Version: [bold]{__version__}[/bold]")
    console.print(f"  Python: [bold]3.11+[/bold]")
    console.print(f"  Framework: [bold]LangGraph + Ollama[/bold]")
    console.print()


if __name__ == "__main__":
    app()
