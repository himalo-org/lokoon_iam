"""Async SQLAlchemy engine, session factory, and declarative base."""

from __future__ import annotations

from collections.abc import AsyncIterator

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.config import Settings, get_settings


class Base(DeclarativeBase):
    """Declarative base for all User Service SQLAlchemy models."""


def create_engine_and_sessionmaker(
    settings: Settings | None = None,
) -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    """Create an async SQLAlchemy engine and session factory from settings."""
    cfg = settings or get_settings()
    url = cfg.resolved_database_url
    engine_kwargs: dict[str, object] = {
        "echo": cfg.db_echo,
        "pool_pre_ping": True,
    }
    if not url.startswith("sqlite"):
        engine_kwargs["pool_size"] = cfg.db_pool_size
        engine_kwargs["max_overflow"] = cfg.db_max_overflow
        # Bound every DB wait so a hung/paused Postgres fails requests fast instead of hanging workers.
        engine_kwargs["pool_timeout"] = 5
        engine_kwargs["connect_args"] = {"timeout": 5, "command_timeout": 30}

    engine = create_async_engine(url, **engine_kwargs)
    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    return engine, session_factory


_default_engine: AsyncEngine | None = None
_default_sessionmaker: async_sessionmaker[AsyncSession] | None = None


def get_engine() -> AsyncEngine:
    global _default_engine, _default_sessionmaker
    if _default_engine is None:
        _default_engine, _default_sessionmaker = create_engine_and_sessionmaker()
    return _default_engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    global _default_engine, _default_sessionmaker
    if _default_sessionmaker is None:
        _default_engine, _default_sessionmaker = create_engine_and_sessionmaker()
    return _default_sessionmaker


async def get_db_session() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency yielding an async database session."""
    factory = get_session_factory()
    async with factory() as session:
        yield session
