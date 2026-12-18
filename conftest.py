"""Tests must not be affected by lab variables in the developer's shell."""

import pytest


@pytest.fixture(autouse=True)
def _no_lab_identity_env(monkeypatch):
    for name in ("AGENT_A_TOKEN", "AGENT_B_TOKEN", "RELAY_AUTH_UNAUTHENTICATED"):
        monkeypatch.delenv(name, raising=False)
