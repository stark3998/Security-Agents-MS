"""Tests for the in-memory secret provider (LOCAL_MODE) + naming helper."""

from __future__ import annotations

import pytest

from src.persistence.secrets import InMemorySecretProvider, secret_name


def test_secret_name_is_deterministic():
    assert secret_name("proj1", "ds1") == "proj-proj1-ds1"


@pytest.mark.asyncio
async def test_set_get_delete_roundtrip():
    provider = InMemorySecretProvider()

    uri = await provider.set_secret("proj-p-ds", "s3cr3t")
    # The returned URI must never contain the secret value.
    assert "s3cr3t" not in uri
    assert uri == "local://secrets/proj-p-ds"

    assert await provider.get_secret("proj-p-ds") == "s3cr3t"

    await provider.delete_secret("proj-p-ds")
    assert await provider.get_secret("proj-p-ds") is None


@pytest.mark.asyncio
async def test_get_missing_returns_none():
    provider = InMemorySecretProvider()
    assert await provider.get_secret("absent") is None


@pytest.mark.asyncio
async def test_delete_missing_is_idempotent():
    provider = InMemorySecretProvider()
    await provider.delete_secret("absent")  # must not raise
