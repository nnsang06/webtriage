"""Regex-based CTF flag matcher across collected text sources."""

from __future__ import annotations

import re

from webtriage.config import DEFAULT_FLAG_REGEX
from webtriage.models import FlagMatch


def find_flags(
    sources: dict[str, str], pattern: str = DEFAULT_FLAG_REGEX
) -> list[FlagMatch]:
    compiled = re.compile(pattern)
    matches: list[FlagMatch] = []
    seen: set[tuple[str, str]] = set()

    for source_name, content in sources.items():
        if not content:
            continue
        for found in compiled.findall(content):
            val = found if isinstance(found, str) else "".join(found)
            key = (source_name, val)
            if key not in seen:
                seen.add(key)
                matches.append(FlagMatch(source=source_name, match=val))

    return matches
