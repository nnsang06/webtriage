"""Inspector for well-known metadata files and public API specs."""

from __future__ import annotations

import asyncio
import json
from urllib.parse import urljoin

from webtriage.client import TriageHttpClient
from webtriage.config import JSON_SPEC_PATHS, WELL_KNOWN_PATHS
from webtriage.models import MetadataFile


async def _fetch_one(
    client: TriageHttpClient, base_url: str, path: str
) -> tuple[MetadataFile | None, str]:
    target = urljoin(base_url, path)
    try:
        resp = await client.get(target)
    except Exception:
        return None, ""

    if resp.status_code >= 400:
        return None, ""

    text = resp.text
    interesting: list[str] = []

    if path in JSON_SPEC_PATHS:
        try:
            parsed = json.loads(text)
        except Exception:
            return None, ""
        if isinstance(parsed, dict):
            if "paths" in parsed and isinstance(parsed["paths"], dict):
                interesting = [f"API path: {p}" for p in list(parsed["paths"].keys())[:25]]
            else:
                interesting = [f"Key: {k}" for k in list(parsed.keys())[:15]]
    elif path == "/robots.txt":
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.lower().startswith(("disallow:", "allow:", "sitemap:")):
                interesting.append(stripped)
    else:
        interesting = [line.strip() for line in text.splitlines()[:10] if line.strip()]

    preview = text[:300].strip()
    return (
        MetadataFile(
            path=path,
            status_code=resp.status_code,
            interesting_lines=interesting,
            preview=preview,
        ),
        text,
    )


async def fetch_metadata_files(
    client: TriageHttpClient, base_url: str
) -> tuple[list[MetadataFile], dict[str, str]]:
    tasks = [_fetch_one(client, base_url, p) for p in WELL_KNOWN_PATHS]
    results = await asyncio.gather(*tasks)

    files: list[MetadataFile] = []
    raw_texts: dict[str, str] = {}
    for path, (meta, raw) in zip(WELL_KNOWN_PATHS, results):
        if meta is not None:
            files.append(meta)
            raw_texts[path] = raw
    return files, raw_texts
