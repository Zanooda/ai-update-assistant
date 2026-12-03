"""FastAPI dependency helpers."""

from __future__ import annotations

from functools import lru_cache

from fastapi import Depends

from app.core.config import Settings, get_settings
from app.core.vault import CredentialVault


@lru_cache
def _cached_vault(master_key: str) -> CredentialVault:
    return CredentialVault(master_key)


def get_vault(settings: Settings = Depends(get_settings)) -> CredentialVault:
    return _cached_vault(settings.vault_master_key)
