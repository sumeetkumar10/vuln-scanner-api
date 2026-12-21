from collections.abc import AsyncIterator
from typing import Annotated

import httpx
from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.clients.osv import OsvClient
from app.core.config import Settings
from app.services.osv_service import OsvService
from app.services.scan_service import ScanService


def get_app_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def get_sessionmaker(request: Request) -> async_sessionmaker[AsyncSession]:
    sessions: async_sessionmaker[AsyncSession] = request.app.state.sessionmaker
    return sessions


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    async with request.app.state.sessionmaker() as session:
        yield session


def get_http_client(request: Request) -> httpx.AsyncClient:
    """The single httpx client created in the lifespan; never one per request."""
    client: httpx.AsyncClient = request.app.state.http_client
    return client


def get_scan_service(
    settings: Annotated[Settings, Depends(get_app_settings)],
    http: Annotated[httpx.AsyncClient, Depends(get_http_client)],
    sessions: Annotated[async_sessionmaker[AsyncSession], Depends(get_sessionmaker)],
) -> ScanService:
    # Cheap per-request wrappers around the shared lifespan client and sessionmaker.
    return ScanService(sessions, OsvService(OsvClient(http, settings), sessions), settings)
