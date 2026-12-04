"""Fixtures for the Threat Intelligence Service tests."""

import pytest

from testsupport import stub_clients


@pytest.fixture
def threats_module(test_db, audit, monkeypatch):
    """The threats service module wired to the test database."""
    from services.threats import app as module

    module.stubs = stub_clients(monkeypatch, module, audit)
    module.app.config["FAULT_INJECTION"] = False
    return module


@pytest.fixture
def client(threats_module):
    """A Flask test client for the threats service."""
    return threats_module.app.test_client()


@pytest.fixture
def threat_body():
    """A valid new indicator."""
    return {"threat_type": "IP Address", "threat_value": "192.0.2.44", "description": "Port scanning the DMZ.",
            "severity": "Medium", "source": "Internal SOC"}
