"""Karna State Models — The shared truth that flows between agents.

All data structures use Pydantic for validation, serialization,
and type safety. No raw dicts — every piece of data is validated.
"""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class ThreatCategory(str, Enum):
    """STRIDE threat categories."""
    SPOOFING = "Spoofing"
    TAMPERING = "Tampering"
    REPUDIATION = "Repudiation"
    INFO_DISCLOSURE = "Information Disclosure"
    DENIAL_OF_SERVICE = "Denial of Service"
    ELEVATION_OF_PRIVILEGE = "Elevation of Privilege"


class Severity(str, Enum):
    """Risk severity levels."""
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"


class ComponentType(str, Enum):
    """Types of system components."""
    WEB_APP = "web_application"
    API = "api"
    MICROSERVICE = "microservice"
    DATABASE = "database"
    MESSAGE_QUEUE = "message_queue"
    CACHE = "cache"
    EXTERNAL_SERVICE = "external_service"
    CLIENT_APP = "client_application"
    LOAD_BALANCER = "load_balancer"
    CDN = "cdn"
    IAM = "identity_provider"
    STORAGE = "object_storage"
    SERVERLESS = "serverless_function"
    CONTAINER = "container"
    GATEWAY = "api_gateway"


class DataSensitivity(str, Enum):
    """Data classification levels."""
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


class TrustZone(str, Enum):
    """Trust boundary zones."""
    UNTRUSTED = "untrusted"
    DMZ = "dmz"
    TRUSTED = "trusted"
    RESTRICTED = "restricted"


# ---------------------------------------------------------------------------
# System Architecture Models
# ---------------------------------------------------------------------------

class Component(BaseModel):
    """A system component (service, database, API, etc.)."""
    id: str = Field(..., description="Unique identifier for the component")
    name: str = Field(..., description="Human-readable component name")
    type: ComponentType = Field(..., description="Component type classification")
    technology: str = Field(default="", description="Technology stack (e.g., Django, PostgreSQL)")
    version: str = Field(default="", description="Version if known")
    data_sensitivity: DataSensitivity = Field(
        default=DataSensitivity.INTERNAL,
        description="Highest sensitivity of data handled",
    )
    trust_zone: TrustZone = Field(
        default=TrustZone.TRUSTED,
        description="Trust boundary zone",
    )
    description: str = Field(default="", description="Component description")
    entry_point: bool = Field(
        default=False,
        description="Whether this is an external entry point",
    )


class DataFlow(BaseModel):
    """A data flow between two components."""
    id: str = Field(default="", description="Flow identifier")
    source: str = Field(..., description="Source component ID")
    destination: str = Field(..., description="Destination component ID")
    protocol: str = Field(default="HTTPS", description="Communication protocol")
    data_type: str = Field(default="", description="Type of data transmitted")
    authenticated: bool = Field(default=False, description="Whether the flow is authenticated")
    encrypted: bool = Field(default=False, description="Whether the flow is encrypted")
    description: str = Field(default="", description="Flow description")


class TrustBoundary(BaseModel):
    """A trust boundary grouping components."""
    id: str = Field(..., description="Boundary identifier")
    name: str = Field(..., description="Boundary name")
    zone: TrustZone = Field(..., description="Trust zone level")
    components: list[str] = Field(default_factory=list, description="Component IDs in this zone")


# ---------------------------------------------------------------------------
# Threat & Vulnerability Models
# ---------------------------------------------------------------------------

class Threat(BaseModel):
    """An identified security threat."""
    id: str = Field(..., description="Unique threat identifier (e.g., T-001)")
    category: ThreatCategory = Field(..., description="STRIDE category")
    title: str = Field(..., description="Short threat title")
    description: str = Field(..., description="Detailed threat description")
    affected_component: str = Field(..., description="Component ID affected")
    affected_flow: str = Field(default="", description="Data flow ID affected, if applicable")
    attack_scenario: str = Field(default="", description="Step-by-step attack scenario")
    likelihood: Severity = Field(default=Severity.MEDIUM, description="Likelihood of exploitation")
    impact: Severity = Field(default=Severity.MEDIUM, description="Business impact if exploited")
    risk_score: str = Field(default="", description="Combined risk rating")
    mitre_technique_id: str = Field(default="", description="MITRE ATT&CK technique ID")
    mitre_technique_name: str = Field(default="", description="MITRE ATT&CK technique name")
    cwe_id: str = Field(default="", description="CWE identifier")
    cwe_name: str = Field(default="", description="CWE name")


class Vulnerability(BaseModel):
    """A known vulnerability from external intelligence."""
    cve_id: str = Field(..., description="CVE identifier")
    description: str = Field(default="", description="Vulnerability description")
    cvss_score: float = Field(default=0.0, description="CVSS v3 base score")
    severity: Severity = Field(default=Severity.MEDIUM, description="Severity rating")
    affected_component: str = Field(default="", description="Component ID affected")
    affected_technology: str = Field(default="", description="Technology name affected")
    exploit_available: bool = Field(default=False, description="Whether a public exploit exists")
    references: list[str] = Field(default_factory=list, description="Reference URLs")
    published_date: str = Field(default="", description="Publication date")


class Mitigation(BaseModel):
    """A recommended security mitigation."""
    id: str = Field(..., description="Unique mitigation identifier (e.g., M-001)")
    threat_id: str = Field(..., description="Associated threat ID")
    title: str = Field(..., description="Short mitigation title")
    description: str = Field(..., description="Detailed description of the mitigation")
    implementation: str = Field(
        default="",
        description="Specific implementation guidance with code examples where applicable",
    )
    priority: Severity = Field(default=Severity.MEDIUM, description="Implementation priority")
    effort: str = Field(default="Medium", description="Estimated implementation effort")
    owasp_control: str = Field(default="", description="Related OWASP ASVS control")
    nist_control: str = Field(default="", description="Related NIST 800-53 control")
    cis_control: str = Field(default="", description="Related CIS control")


# ---------------------------------------------------------------------------
# Karna Shared State — The core object flowing through the agent graph
# ---------------------------------------------------------------------------

class KarnaState(BaseModel):
    """The shared state that flows through the entire agent graph.

    Every agent reads from and writes to this state. LangGraph manages
    the state transitions between agent nodes.
    """

    # --- Input ---
    system_name: str = Field(default="", description="Name of the system being modeled")
    system_description: str = Field(default="", description="Raw system description from user")
    input_format: str = Field(default="text", description="Input format: 'yaml' or 'text'")

    # --- Vishwakarma (Architect Agent) output ---
    components: list[Component] = Field(default_factory=list, description="System components")
    data_flows: list[DataFlow] = Field(default_factory=list, description="Data flows")
    trust_boundaries: list[TrustBoundary] = Field(
        default_factory=list, description="Trust boundaries"
    )
    entry_points: list[str] = Field(
        default_factory=list, description="External entry point component IDs"
    )
    architecture_summary: str = Field(default="", description="AI-generated architecture summary")

    # --- Shakuni (Threat Analyst Agent) output ---
    threats: list[Threat] = Field(default_factory=list, description="Identified threats")

    # --- Narada (Vulnerability Researcher Agent) output ---
    vulnerabilities: list[Vulnerability] = Field(
        default_factory=list, description="Known vulnerabilities"
    )

    # --- Vidura (Mitigation Advisor Agent) output ---
    mitigations: list[Mitigation] = Field(
        default_factory=list, description="Recommended mitigations"
    )

    # --- Vyasa (Report Generator Agent) output ---
    report_html: str = Field(default="", description="Generated HTML report")
    dfd_mermaid: str = Field(default="", description="Mermaid DFD diagram code")
    executive_summary: str = Field(default="", description="Executive summary text")
    risk_summary: dict = Field(default_factory=dict, description="Risk statistics")

    # --- Agent coordination ---
    current_phase: str = Field(default="input", description="Current workflow phase")
    user_feedback: list[str] = Field(
        default_factory=list, description="User feedback/corrections"
    )
    messages: list[dict] = Field(
        default_factory=list, description="Agent communication messages"
    )
    errors: list[str] = Field(default_factory=list, description="Error messages")

    class Config:
        """Pydantic config."""
        use_enum_values = True


# ---------------------------------------------------------------------------
# Input Schema for YAML parsing
# ---------------------------------------------------------------------------

class YAMLSystemInput(BaseModel):
    """Schema for validating YAML system input files."""
    system: dict = Field(..., description="System metadata (name, description)")
    components: list[dict] = Field(..., description="List of system components")
    data_flows: list[dict] = Field(default_factory=list, description="Data flow definitions")
    trust_boundaries: Optional[list[dict]] = Field(
        default=None, description="Trust boundary definitions"
    )
