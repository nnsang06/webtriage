"""Async HTTP client wrapper with rate limiting and same-origin helpers."""

from __future__ import annotations

import asyncio
from urllib.parse import urlparse

import httpx

from webtriage.config import DEFAULT_CONCURRENCY, DEFAULT_TIMEOUT, DEFAULT_USER_AGENT


def is_same_origin(base_url: str, candidate_url: str) -> bool:
    base = urlparse(base_url)
    cand = urlparse(candidate_url)
    if not cand.scheme and not cand.netloc:
        return True
    return (base.scheme, base.netloc) == (cand.scheme, cand.netloc)


class TriageHttpClient:
    def __init__(
        self,
        timeout: float = DEFAULT_TIMEOUT,
        concurrency: int = DEFAULT_CONCURRENCY,
        verify_tls: bool = True,
        user_agent: str = DEFAULT_USER_AGENT,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._semaphore = asyncio.Semaphore(max(1, concurrency))
        self._client = httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=True,
            verify=verify_tls,
            headers={"User-Agent": user_agent},
            transport=transport,
        )

    async def __aenter__(self) -> TriageHttpClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self._client.aclose()

    async def get(self, url: str) -> httpx.Response:
        async with self._semaphore:
            return await self._client.get(url)
