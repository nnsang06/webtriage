"""Static JavaScript inspector for API endpoints and source maps."""

from __future__ import annotations

import re

from webtriage.models import JsFileAnalysis

ENDPOINT_RE = re.compile(
    r"""["']((?:/[a-zA-Z0-9_.-]+)+(?:\?[a-zA-Z0-9_=&.-]+)?|https?://[^\s"']+)["']"""
)
SOURCEMAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s]+)")

STATIC_EXT_IGNORE = (".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2")


def analyze_js(js_content: str, url: str) -> JsFileAnalysis:
    endpoints: list[str] = []
    seen: set[str] = set()

    for match in ENDPOINT_RE.findall(js_content):
        lower = match.lower()
        if lower.endswith(STATIC_EXT_IGNORE):
            continue
        if match not in seen:
            seen.add(match)
            endpoints.append(match)

    sm_match = SOURCEMAP_RE.search(js_content)
    source_map = sm_match.group(1) if sm_match else None

    return JsFileAnalysis(
        url=url,
        endpoints=endpoints,
        source_map=source_map,
    )
