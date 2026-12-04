"""Fixtures for the Vulnerability Management Service tests."""

import pytest

from testsupport import stub_clients


@pytest.fixture
def vulnerabilities_module(test_db, audit, monkeypatch):
    """The vulnerabilities service module wired to the test database."""
    from services.vulnerabilities import app as module

    module.stubs = stub_clients(monkeypatch, module, audit)
    module.app.config["FAULT_INJECTION"] = False
    return module


@pytest.fixture
def client(vulnerabilities_module):
    """A Flask test client for the vulnerabilities service."""
    return vulnerabilities_module.app.test_client()


@pytest.fixture
def vuln_body():
    """A valid new vulnerability."""
    return {"title": "Outdated OpenSSH", "description": "OpenSSH 8.2 is affected by a race condition.",
            "cve_id": "cve-2024-6387", "cvss_score": 8.1, "severity": "High", "asset_id": 2,
            "discovery_source": "Nessus scan"}