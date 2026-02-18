"""Karna Test Suite — Unit tests for state models, parsers, and configuration."""

import pytest
from karna.state.models import (
    Component,
    ComponentType,
    DataFlow,
    DataSensitivity,
    KarnaState,
    Mitigation,
    Severity,
    Threat,
    ThreatCategory,
    TrustBoundary,
    TrustZone,
    Vulnerability,
)


class TestComponent:
    """Test Component model creation and validation."""

    def test_create_component(self):
        comp = Component(
            id="web_app",
            name="Web Application",
            type=ComponentType.WEB_APP,
            technology="Django 4.2",
            trust_zone=TrustZone.DMZ,
            data_sensitivity=DataSensitivity.CONFIDENTIAL,
        )
        assert comp.id == "web_app"
        assert comp.type == ComponentType.WEB_APP
        assert comp.trust_zone == TrustZone.DMZ

    def test_component_defaults(self):
        comp = Component(id="test", name="Test", type=ComponentType.MICROSERVICE)
        assert comp.technology == ""
        assert comp.trust_zone == TrustZone.TRUSTED
        assert comp.data_sensitivity == DataSensitivity.INTERNAL
        assert comp.entry_point is False


class TestDataFlow:
    """Test DataFlow model."""

    def test_create_data_flow(self):
        flow = DataFlow(
            source="web_app",
            destination="api",
            protocol="HTTPS",
            authenticated=True,
            encrypted=True,
        )
        assert flow.source == "web_app"
        assert flow.encrypted is True

    def test_insecure_defaults(self):
        flow = DataFlow(source="a", destination="b")
        assert flow.authenticated is False
        assert flow.encrypted is False


class TestThreat:
    """Test Threat model."""

    def test_create_threat(self):
        threat = Threat(
            id="T-001",
            category=ThreatCategory.SPOOFING,
            title="Authentication Bypass",
            description="Attacker bypasses authentication",
            affected_component="api",
            likelihood=Severity.HIGH,
            impact=Severity.CRITICAL,
        )
        assert threat.id == "T-001"
        assert threat.category == ThreatCategory.SPOOFING

    def test_threat_with_mappings(self):
        threat = Threat(
            id="T-002",
            category=ThreatCategory.TAMPERING,
            title="SQL Injection",
            description="Unsanitized input allows SQL injection",
            affected_component="db",
            mitre_technique_id="T1190",
            cwe_id="CWE-89",
        )
        assert threat.mitre_technique_id == "T1190"
        assert threat.cwe_id == "CWE-89"


class TestVulnerability:
    """Test Vulnerability model."""

    def test_create_vulnerability(self):
        vuln = Vulnerability(
            cve_id="CVE-2024-1234",
            cvss_score=9.8,
            severity=Severity.CRITICAL,
            exploit_available=True,
        )
        assert vuln.cve_id == "CVE-2024-1234"
        assert vuln.cvss_score == 9.8
        assert vuln.exploit_available is True


class TestMitigation:
    """Test Mitigation model."""

    def test_create_mitigation(self):
        mit = Mitigation(
            id="M-001",
            threat_id="T-001",
            title="Implement OAuth 2.0",
            description="Replace basic auth with OAuth 2.0",
            priority=Severity.HIGH,
            nist_control="AC-2",
            owasp_control="V2.1.1",
        )
        assert mit.id == "M-001"
        assert mit.nist_control == "AC-2"


class TestKarnaState:
    """Test the shared KarnaState."""

    def test_empty_state(self):
        state = KarnaState()
        assert state.components == []
        assert state.threats == []
        assert state.current_phase == "input"

    def test_state_with_components(self):
        state = KarnaState(
            system_name="Test System",
            components=[
                Component(
                    id="app", name="App",
                    type=ComponentType.WEB_APP,
                ),
            ],
        )
        assert len(state.components) == 1
        assert state.system_name == "Test System"

    def test_state_serialization(self):
        state = KarnaState(system_name="Test")
        data = state.model_dump()
        assert isinstance(data, dict)
        assert data["system_name"] == "Test"

        # Roundtrip
        restored = KarnaState(**data)
        assert restored.system_name == "Test"
