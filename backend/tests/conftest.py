"""Shared pytest fixtures for Update Assistant backend tests."""

from __future__ import annotations

from collections.abc import AsyncGenerator

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

import app.backups  # noqa: F401
import app.connectors  # noqa: F401
from app.core.config import Settings
from app.core.database import Base
from app.core.vault import CredentialVault


@pytest.fixture
def test_settings(tmp_path) -> Settings:
    return Settings(
        data_dir=tmp_path,
        database_url="sqlite+aiosqlite:///:memory:",
        vault_master_key="test-master-key-for-unit-tests-0123456789",
        jwt_secret="test-jwt-secret-for-unit-tests-0123456789",
        ai_base_url="http://mock-llm.local/v1",
        ai_api_key="test-key",
        ai_model="mock-model",
    )


@pytest.fixture
def test_vault(test_settings: Settings) -> CredentialVault:
    return CredentialVault(test_settings.vault_master_key)


@pytest_asyncio.fixture
async def db_session_factory() -> AsyncGenerator[async_sessionmaker[AsyncSession], None]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    try:
        yield factory
    finally:
        await engine.dispose()


@pytest_asyncio.fixture
async def db_session(db_session_factory: async_sessionmaker[AsyncSession]) -> AsyncGenerator[AsyncSession, None]:
    async with db_session_factory() as session:
        yield session
