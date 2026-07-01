# src/persistence/__init__.py
"""Persistence layer: project metadata (Cosmos DB) and secrets (Key Vault).

LOCAL_MODE swaps in fully in-memory implementations so the app is demoable with
zero Azure dependencies and makes no network calls.
"""

from .repository import (
    CosmosProjectRepository,
    InMemoryProjectRepository,
    ProjectNotFoundError,
    ProjectRepository,
)
from .secrets import (
    InMemorySecretProvider,
    KeyVaultSecretProvider,
    SecretProvider,
    secret_name,
)

__all__ = [
    "ProjectRepository",
    "CosmosProjectRepository",
    "InMemoryProjectRepository",
    "ProjectNotFoundError",
    "SecretProvider",
    "KeyVaultSecretProvider",
    "InMemorySecretProvider",
    "secret_name",
]
