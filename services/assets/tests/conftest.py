"""Fixtures for the Asset Management Service tests."""

import pytest

from testsupport import db_user_lookup, stub_clients


@pytest.fixture
def assets_module(test_db, audit, monkeypatch):
    """The assets service module wired to the test database; user lookups read the test database."""
    from services.assets import app as module

    stub_clients(monkeypatch, module, audit)
    monkeypatch.setattr(module, "get_user", db_user_lookup)
    module.app.config["FAULT_INJECTION"] = False
    return module


@pytest.fixture
def client(assets_module):
    """A Flask test client for the assets service."""
    return assets_module.app.test_client()


@pytest.fixture
def asset_body():
    """A valid new asset."""
    return {"asset_name": "VPN-GW-01", "asset_type": "Network Device", "ip_address": "10.0.0.5",
            "department": "IT", "owner_id": 1, "criticality": "High", "operating_system": "FortiOS 7",
            "location": "Server room"}
