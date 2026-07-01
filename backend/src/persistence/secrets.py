# src/persistence/secrets.py
"""Secret storage abstraction: Azure Key Vault (real) or in-memory (LOCAL_MODE).

Secrets are **write-only** from the API's perspective: they are accepted on
create/update, stored here, and never returned to clients or logged. Only the
credential build path (:mod:`clients.credentials`) reads them back to construct a
``ClientSecretCredential``.

Secret names follow ``proj-{project_id}-{datasource_id}`` (see :func:`secret_name`).
"""

from __future__ import annotations

import logging
from typing import Protocol, runtime_checkable

logger = logging.getLogger(__name__)


def secret_name(project_id: str, datasource_id: str) -> str:
    """Return the deterministic Key Vault secret name for a data source."""
    return f"proj-{project_id}-{datasource_id}"


@runtime_checkable
class SecretProvider(Protocol):
    """Stores and retrieves per-data-source secrets. Never logs secret values."""

    async def set_secret(self, name: str, value: str) -> str:
        """Store *value* under *name*; return the secret's identifier/URI."""
        ...

    async def get_secret(self, name: str) -> str | None:
        """Return the secret stored under *name*, or ``None`` if absent."""
        ...

    async def delete_secret(self, name: str) -> None:
        """Delete the secret stored under *name* (idempotent)."""
        ...

    async def aclose(self) -> None:
        """Release any underlying resources."""
        ...


class InMemorySecretProvider:
    """LOCAL_MODE secret store — deterministic, in-process, no network.

    Makes service-principal mode testable offline: a stored secret is echoed back
    to the credential builder (which itself no-ops in LOCAL_MODE), and the URI is
    a stable fake so :class:`SecretRef` round-trips deterministically.
    """

    def __init__(self) -> None:
        self._store: dict[str, str] = {}

    async def set_secret(self, name: str, value: str) -> str:
        self._store[name] = value
        # Deterministic fake URI — never contains the value.
        return f"local://secrets/{name}"

    async def get_secret(self, name: str) -> str | None:
        return self._store.get(name)

    async def delete_secret(self, name: str) -> None:
        self._store.pop(name, None)

    async def aclose(self) -> None:  # pragma: no cover - nothing to release
        return None


class KeyVaultSecretProvider:
    """Azure Key Vault secret store via ``azure.keyvault.secrets.aio``.

    Uses ``DefaultAzureCredential`` (managed identity preferred). Only the
    credential builder ever reads secrets back; values are never logged.
    """

    def __init__(self, vault_uri: str) -> None:
        from azure.identity.aio import (  # type: ignore[import-untyped]
            DefaultAzureCredential,
        )
        from azure.keyvault.secrets.aio import (  # type: ignore[import-untyped]
            SecretClient,
        )

        self._credential = DefaultAzureCredential()
        self._client = SecretClient(vault_url=vault_uri, credential=self._credential)

    async def set_secret(self, name: str, value: str) -> str:
        secret = await self._client.set_secret(name, value)
        logger.info("Stored secret %s in Key Vault", name)  # name only — never value
        return secret.id or name

    async def get_secret(self, name: str) -> str | None:
        from azure.core.exceptions import (  # type: ignore[import-untyped]
            ResourceNotFoundError,
        )

        try:
            secret = await self._client.get_secret(name)
        except ResourceNotFoundError:
            return None
        return secret.value

    async def delete_secret(self, name: str) -> None:
        from azure.core.exceptions import (  # type: ignore[import-untyped]
            ResourceNotFoundError,
        )

        try:
            poller = await self._client.begin_delete_secret(name)
            await poller.wait()
        except ResourceNotFoundError:
            return
        logger.info("Deleted secret %s from Key Vault", name)

    async def aclose(self) -> None:
        await self._client.close()
        await self._credential.close()
