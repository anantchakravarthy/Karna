<p align="center">
<pre>
    ██╗  ██╗ █████╗ ██████╗ ███╗   ██╗ █████╗
    ██║ ██╔╝██╔══██╗██╔══██╗████╗  ██║██╔══██╗
    █████╔╝ ███████║██████╔╝██╔██╗ ██║███████║
    ██╔═██╗ ██╔══██║██╔══██╗██║╚██╗██║██╔══██║
    ██║  ██╗██║  ██║██║  ██║██║ ╚████║██║  ██║
    ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝
</pre>
</p>

<h3 align="center">⚔️ Multi-Agent AI Threat Modeling System ⚔️</h3>

<p align="center">
<em>Unmatched in skill. Unwavering in duty. Relentless in protecting what matters.</em>
</p>

<p align="center">
<a href="#features">Features</a> •
<a href="#agents">Agents</a> •
<a href="#quick-start">Quick Start</a> •
<a href="#usage">Usage</a> •
<a href="#architecture">Architecture</a> •
<a href="#security">Security</a>
</p>

---

## 🏹 About

**Karna** is a multi-agent AI-powered threat modeling system that automates security analysis of software architectures. Named after the legendary warrior from the Mahabharata — renowned for his unmatched skill, unwavering loyalty, and armor that made him invincible — Karna provides an impenetrable shield for your applications.

Built with **LangGraph** for stateful multi-agent coordination and **Ollama** for local, private LLM inference, Karna deploys six specialized agents — each named after a Mahabharata character — to decompose your system, identify STRIDE threats, research vulnerabilities, recommend mitigations, and generate professional reports.

```
                    ┌─────────────┐
                    │  Sutradhara │  🎭 The Orchestrator
                    │ (LangGraph) │  Controls the entire flow
                    └──────┬──────┘
                           │
         ┌─────────────────┼─────────────────┐
         │                 │                 │
   ┌─────▼─────┐   ┌──────▼──────┐   ┌──────▼──────┐
   │Vishwakarma│   │   Shakuni   │   │   Narada    │
   │ Architect │   │   Threat    │   │    Vuln     │
   │   Agent   │   │  Analyst    │   │ Researcher  │
   └─────┬─────┘   └──────┬──────┘   └──────┬──────┘
         │                 │                 │
         │          ┌──────▼──────┐          │
         │          │   Vidura    │          │
         │          │ Mitigation  │          │
         │          │  Advisor    │          │
         │          └──────┬──────┘          │
         │                 │                 │
         └─────────────────┼─────────────────┘
                           │
                    ┌──────▼──────┐
                    │    Vyasa    │  📜 The Chronicler
                    │   Report    │  Generates reports
                    │  Generator  │
                    └─────────────┘
```

## ✨ Features

| Feature | Description |
|---------|-------------|
| 🤖 **6 Specialized AI Agents** | Each agent has a focused role in the threat modeling pipeline |
| 📊 **STRIDE Analysis** | Systematic threat identification per component and data flow |
| 🔗 **MITRE ATT&CK Mapping** | Every threat mapped to ATT&CK techniques and CWE weaknesses |
| 🔍 **Vulnerability Research** | Identifies known CVEs for your technology stack |
| 🛡️ **Actionable Mitigations** | Prioritized fixes with OWASP/NIST/CIS control mappings |
| 📋 **YAML + Free-Text Input** | Describe your system in structured YAML or plain English |
| 📜 **HTML + CLI Reports** | Professional dark-mode HTML reports and Rich terminal output |
| 📐 **Data Flow Diagrams** | Auto-generated Mermaid DFD diagrams |
| 🔒 **100% Local & Private** | Ollama LLM — your architecture never leaves your machine |
| ⚡ **LangGraph Orchestration** | Stateful, graph-based agent workflow with error handling |

## 🎭 Agents

Each agent is named after a character from the **Mahabharata**, reflecting their role:

| Agent | Name | Role | Inspiration |
|-------|------|------|-------------|
| 🎭 | **Sutradhara** | Orchestrator | The stage director who controls the flow of the drama |
| 🏗️ | **Vishwakarma** | Architect | The divine architect who designed the celestial cities |
| ⚔️ | **Shakuni** | Threat Analyst | The master strategist who foresaw every move |
| 📡 | **Narada** | Vuln Researcher | The all-knowing sage who traverses all realms |
| 🛡️ | **Vidura** | Mitigation Advisor | The wisest counselor whose advice prevents war |
| 📜 | **Vyasa** | Report Generator | The chronicler who composed the Mahabharata |

## 🚀 Quick Start

### Prerequisites

- **Python 3.11+**
- **Ollama** — [Install Ollama](https://ollama.ai/download)
- **Git**

### Installation

```bash
# 1. Clone the repository
git clone https://github.com/anantchakravarthy/Karna.git
cd Karna

# 2. Create virtual environment
python -m venv .venv

# Windows:
.venv\Scripts\activate
# macOS/Linux:
# source .venv/bin/activate

# 3. Install Karna
pip install -e ".[dev]"

# 4. Pull an Ollama model
ollama pull llama3.1:8b
```

### Verify Installation

```bash
# Check version
karna version

# Run tests
pytest tests/ -v
```

## 💻 Usage

### Option 1: YAML Input (Recommended)

Create a YAML file describing your system architecture:

```yaml
# my_system.yaml
system:
  name: "My Web Application"
  description: "A web app with React frontend and Django API"

components:
  - id: frontend
    name: React Frontend
    type: web_application
    technology: React 18
    trust_zone: untrusted
    entry_point: true

  - id: api
    name: Django API
    type: api
    technology: Django 5.0
    trust_zone: dmz

  - id: database
    name: PostgreSQL
    type: database
    technology: PostgreSQL 16
    trust_zone: restricted
    data_sensitivity: restricted

data_flows:
  - from: frontend
    to: api
    protocol: HTTPS
    data: "API requests"
    authenticated: true
    encrypted: true

  - from: api
    to: database
    protocol: TCP
    data: "SQL queries"
    authenticated: true
    encrypted: true
```

Run the analysis:

```bash
karna analyze --file my_system.yaml
```

### Option 2: Free-Text Input

```bash
karna analyze --text "Our platform is a React SPA connecting to a Node.js API gateway, which routes to Python microservices. We use PostgreSQL for data storage, Redis for caching, and Stripe for payments. The API is exposed via HTTPS but internal services communicate over unencrypted HTTP."
```

### Option 3: Interactive Mode

```bash
karna analyze --interactive
```

This launches a guided session where you describe your system step by step.

### Advanced Options

```bash
# Use a different Ollama model
karna analyze --file system.yaml --model mistral:7b

# Specify output directory
karna analyze --file system.yaml --output ./reports

# Non-interactive mode (for CI/CD)
karna analyze --file system.yaml --no-interactive

# Verbose logging
karna analyze --file system.yaml --verbose

# Show example YAML
karna example
```

## 🏗️ Architecture

### Project Structure

```
Karna/
├── src/karna/
│   ├── __init__.py          # Package metadata
│   ├── __main__.py          # python -m karna entrypoint
│   ├── cli.py               # Typer CLI application
│   ├── config.py            # Configuration management
│   ├── agents/
│   │   ├── __init__.py
│   │   ├── orchestrator.py  # 🎭 Sutradhara — LangGraph workflow
│   │   ├── architect.py     # 🏗️ Vishwakarma — Architecture decomposition
│   │   ├── threat_analyst.py # ⚔️ Shakuni — STRIDE threat analysis
│   │   ├── vuln_researcher.py # 📡 Narada — CVE/vuln research
│   │   ├── mitigation_advisor.py # 🛡️ Vidura — Mitigation recommendations
│   │   └── report_generator.py  # 📜 Vyasa — Report generation
│   ├── state/
│   │   ├── __init__.py
│   │   └── models.py        # Pydantic state models
│   ├── parsers/
│   │   ├── __init__.py
│   │   ├── yaml_parser.py   # YAML input parser
│   │   └── text_parser.py   # Free-text input parser
│   └── utils/
│       └── __init__.py      # Rich console, logging, ASCII art
├── tests/
│   ├── test_models.py       # State model tests
│   ├── test_parsers.py      # Parser tests
│   └── test_config.py       # Configuration tests
├── examples/
│   └── ecommerce.yaml       # Full example system
├── pyproject.toml            # Project configuration
├── LICENSE                   # MIT License
├── SECURITY.md               # Security policy
└── README.md                 # This file
```

### Agent Pipeline

```mermaid
graph LR
    A[📥 Input] --> B[🏗️ Vishwakarma<br>Architect]
    B --> C{Components<br>found?}
    C -->|Yes| D[⚔️ Shakuni<br>Threat Analyst]
    C -->|No| E[❌ Error Handler]
    D --> F{Threats<br>found?}
    F -->|Yes| G[📡 Narada<br>Vuln Researcher]
    F -->|No| I[📜 Vyasa<br>Report Generator]
    G --> H[🛡️ Vidura<br>Mitigation Advisor]
    H --> I
    I --> J[📊 Output]
    E --> J
```

### Technology Stack

| Layer | Technology | Purpose |
|-------|-----------|---------|
| **LLM** | Ollama (llama3.1) | Local, private AI inference |
| **Orchestration** | LangGraph | Stateful multi-agent graph |
| **LLM Framework** | LangChain | LLM abstraction layer |
| **CLI** | Typer + Rich | Beautiful terminal interface |
| **Validation** | Pydantic v2 | Data validation & serialization |
| **HTTP Client** | httpx | Async HTTP with TLS verification |
| **YAML** | PyYAML (safe_load) | Secure YAML parsing |
| **Testing** | pytest | Test framework |
| **Linting** | Ruff + Bandit | Code quality + security scanning |

## 🔒 Security

Karna follows strict secure coding principles:

- **🔐 Local LLM** — Your architecture descriptions never leave your machine
- **🛡️ Input Validation** — All inputs sanitized, size-limited, and schema-validated
- **🔒 Safe YAML** — `yaml.safe_load()` prevents arbitrary code execution
- **🚫 No eval/exec** — Zero dynamic code execution
- **✅ Output Escaping** — All HTML output uses `html.escape()`
- **🔗 TLS Verification** — All external API calls enforce certificate validation
- **📦 Secure Dependencies** — Only well-maintained, audited libraries
- **🤖 LLM Output Validation** — All AI responses treated as untrusted data

See [SECURITY.md](SECURITY.md) for the full security policy and vulnerability reporting.

## ⚙️ Configuration

Configure Karna via environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `KARNA_OLLAMA_MODEL` | `llama3.1:8b` | Ollama model name |
| `KARNA_OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama API URL |
| `KARNA_OLLAMA_TEMPERATURE` | `0.3` | LLM temperature (0-2) |
| `KARNA_NVD_API_KEY` | *(empty)* | Optional NVD API key |
| `KARNA_OUTPUT_DIR` | `./output` | Report output directory |
| `KARNA_VERBOSE` | `false` | Verbose logging |

## 🧪 Testing

```bash
# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=karna --cov-report=html

# Security scan
ruff check src/ --select S

# Type checking
mypy src/karna/
```

## 📊 Sample Output

When you run Karna, you'll see:

```
    ██╗  ██╗ █████╗ ██████╗ ███╗   ██╗ █████╗
    ██║ ██╔╝██╔══██╗██╔══██╗████╗  ██║██╔══██╗
    █████╔╝ ███████║██████╔╝██╔██╗ ██║███████║
    ██╔═██╗ ██╔══██║██╔══██╗██║╚██╗██║██╔══██║
    ██║  ██╗██║  ██║██║  ██║██║ ╚████║██║  ██║
    ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝

    ⚔️  Multi-Agent AI Threat Modeling System  ⚔️

  🎭 Sutradhara (The Orchestrator): Initiating threat model...
  🏗️ Vishwakarma (The Divine Architect): Decomposing architecture...
  ✅ Architecture: 8 components, 7 flows, 4 trust boundaries

  ⚔️ Shakuni (The Strategist): STRIDE threat analysis...
  ✅ Identified 15 threats [Spoofing: 3, Tampering: 3, ...]

  📡 Narada (The All-Knowing): Researching vulnerabilities...
  ✅ Found 6 vulnerabilities [Critical: 1, High: 2, ...]

  🛡️ Vidura (The Wise Counselor): Generating mitigations...
  ✅ Generated 12 mitigations [Critical: 2, High: 4, ...]

  📜 Vyasa (The Chronicler): Generating reports...
  ✅ HTML report saved to: ./output/karna_threat_model.html
  ✅ Report generation complete! ⚔️

  🎭 Sutradhara: Mission complete! ⚔️
```

Plus a beautifully formatted Rich CLI table and a professional HTML report.

## 🗺️ Roadmap

- [ ] **Phase 2**: SARIF output for CI/CD integration
- [ ] **Phase 3**: PASTA risk analysis methodology
- [ ] **Phase 4**: LINDDUN privacy threat modeling
- [ ] **Phase 5**: Infrastructure as Code (Terraform/CloudFormation) parsing
- [ ] **Phase 6**: VAST visual threat modeling
- [ ] **Phase 7**: PDF report generation
- [ ] **Phase 8**: Web UI dashboard

## 📜 License

MIT License — see [LICENSE](LICENSE) for details.

## 🙏 Acknowledgments

- **Mahabharata** — For the timeless characters that inspire this tool's architecture
- **OWASP** — For threat modeling methodologies and security standards
- **MITRE** — For ATT&CK and CWE frameworks
- **LangGraph** — For making multi-agent coordination elegant
- **Ollama** — For making local LLM inference accessible

---

<p align="center">
<strong>⚔️ Built by <a href="https://github.com/anantchakravarthy">Ananth Chakravarthy</a> ⚔️</strong>
<br>
<em>"Like Karna's divine armor, this tool shields what matters most."</em>
</p>
