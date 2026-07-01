"""Startup guard: LOCAL_MODE must never run in a production environment (Fix 1).

LOCAL_MODE disables auth + RBAC and returns an all-projects admin mock user, so a
deployed Container App with LOCAL_MODE toggled on would collapse all access
control. ``assert_safe_environment`` fails fast at startup in that case.
"""

from __future__ import annotations

import pytest

from src.config import Settings, assert_safe_environment


def test_local_mode_in_production_raises():
    settings = Settings(LOCAL_MODE=True, ENVIRONMENT="production")
    with pytest.raises(RuntimeError, match="LOCAL_MODE must not be enabled in production"):
        assert_safe_environment(settings)


def test_local_mode_in_development_ok():
    settings = Settings(LOCAL_MODE=True, ENVIRONMENT="development")
    # Must not raise.
    assert assert_safe_environment(settings) is None


def test_prod_mode_in_production_ok():
    settings = Settings(LOCAL_MODE=False, ENVIRONMENT="production")
    assert assert_safe_environment(settings) is None


def test_environment_defaults_to_production():
    """Default ENVIRONMENT is production so the guard is on unless opted out."""
    assert Settings().ENVIRONMENT == "production"


def test_prod_mode_default_environment_ok():
    """LOCAL_MODE=False with the default (production) environment is allowed."""
    assert assert_safe_environment(Settings(LOCAL_MODE=False)) is None
