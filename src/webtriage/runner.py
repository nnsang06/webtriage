"""Async triage orchestrator with redirect, inline JS, metadata, and depth-1 crawl."""

from __future__ import annotations

import asyncio
from urllib.parse import urljoin, urlparse

from webtriage.analyzers.flag_matcher import find_flags
from webtriage.analyzers.headers import analyze_headers, fingerprint_tech, parse_set_cookie
from webtriage.analyzers.html_parser import analyze_html
from webtriage.analyzers.js_inspector import analyze_js
from webtriage.analyzers.metadata import fetch_metadata_files
from webtriage.analyzers.tokens import analyze_tokens
from webtriage.client import TriageHttpClient, is_same_origin
from webtriage.config import (
    DEFAULT_FLAG_REGEX,
    DEFAULT_MAX_CRAWL_PAGES,
    DEFAULT_MAX_JS_FILES,
    STATIC_ASSET_EXTENSIONS,
)
from webtriage.models import CrawledPage, JsFileAnalysis, TriageReport


def _is_crawlable_url(base_url: str, candidate: str) -> bool:
    if not candidate or not is_same_origin(base_url, candidate):
        return False
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https"):
        return False
    path_low = parsed.path.lower()
    if any(path_low.endswith(ext) for ext in STATIC_ASSET_EXTENSIONS):
        return False
    return True


async def run_triage(
    target_url: str,
    client: TriageHttpClient,
    flag_regex: str = DEFAULT_FLAG_REGEX,
    max_js_files: int = DEFAULT_MAX_JS_FILES,
    max_crawl_pages: int = DEFAULT_MAX_CRAWL_PAGES,
) -> TriageReport:
    errors: list[str] = []
    resp = await client.get(target_url)
    final_url = str(resp.url)
    html_text = resp.text

    header_analysis = analyze_headers(resp)
    html_analysis = analyze_html(html_text, final_url)

    # Enrich tech fingerprinting with HTML & meta tags
    extra_tech = fingerprint_tech(
        server=header_analysis.server,
        powered_by=header_analysis.powered_by,
        cookies=header_analysis.cookies,
        html_text=html_text,
        meta_tags=html_analysis.meta_tags,
    )
    for t in extra_tech:
        if t not in header_analysis.detected_tech:
            header_analysis.detected_tech.append(t)

    js_urls = html_analysis.script_urls[:max_js_files]

    async def _fetch_js(url: str) -> tuple[str, str | None]:
        try:
            r = await client.get(url)
            if r.status_code < 400:
                return url, r.text
        except Exception as exc:
            errors.append(f"JS fetch failed ({url}): {exc}")
        return url, None

    meta_task = fetch_metadata_files(client, final_url)
    js_tasks = [_fetch_js(u) for u in js_urls]

    (metadata_files, meta_raw), js_results = await asyncio.gather(
        meta_task, asyncio.gather(*js_tasks)
    )

    js_analyses: list[JsFileAnalysis] = []
    text_sources: dict[str, str] = {
        "response_html": html_text,
        "response_headers": "\n".join(f"{k}: {v}" for k, v in resp.headers.items()),
    }

    # Include redirect history headers & cookies in token/flag analysis
    for idx, hop in enumerate(resp.history, start=1):
        text_sources[f"redirect_{idx}_headers"] = "\n".join(
            f"{k}: {v}" for k, v in hop.headers.items()
        )
        for sc in hop.headers.get_list("set-cookie"):
            cname = sc.split("=", 1)[0].strip()
            text_sources[f"redirect_{idx}_cookie:{cname}"] = sc

    for sc in resp.headers.get_list("set-cookie"):
        text_sources[f"set-cookie:{sc.split('=', 1)[0].strip()}"] = sc

    for idx, comment in enumerate(html_analysis.comments, start=1):
        text_sources[f"html_comment_{idx}"] = comment

    # Analyze inline scripts
    for idx, inline_js in enumerate(html_analysis.inline_scripts, start=1):
        label = f"inline-script#{idx} ({final_url})"
        inline_res = analyze_js(inline_js, label)
        if inline_res.endpoints or inline_res.source_map:
            js_analyses.append(inline_res)
        text_sources[f"inline_js_{idx}"] = inline_js

    for url, js_body in js_results:
        if js_body is not None:
            js_analyses.append(analyze_js(js_body, url))
            text_sources[f"js:{url}"] = js_body

    for path, raw in meta_raw.items():
        text_sources[f"metadata:{path}"] = raw

    # Lightweight Depth-1 Crawl of internal links and robots.txt entries
    crawled_pages: list[CrawledPage] = []
    if max_crawl_pages > 0:
        candidates: list[str] = []
        visited = {final_url.rstrip("/"), target_url.rstrip("/")}

        for link in html_analysis.internal_links:
            norm = link.rstrip("/")
            if norm not in visited and _is_crawlable_url(final_url, link):
                visited.add(norm)
                candidates.append(link)

        for meta in metadata_files:
            if meta.path == "/robots.txt":
                for line in meta.interesting_lines:
                    if ":" in line:
                        directive, val = line.split(":", 1)
                        val = val.strip()
                        if directive.lower() in ("disallow", "allow") and val.startswith("/") and "*" not in val:
                            full = urljoin(final_url, val)
                            norm = full.rstrip("/")
                            if norm not in visited and _is_crawlable_url(final_url, full):
                                visited.add(norm)
                                candidates.append(full)

        async def _crawl_one(url: str) -> tuple[str, object | None]:
            try:
                r = await client.get(url)
                return url, r
            except Exception as exc:
                errors.append(f"Crawl failed ({url}): {exc}")
                return url, None

        crawl_results = await asyncio.gather(*[_crawl_one(u) for u in candidates[:max_crawl_pages]])
        for url, page_resp in crawl_results:
            if page_resp is None:
                continue
            p_html = analyze_html(page_resp.text, str(page_resp.url))
            p_cookies = [parse_set_cookie(sc) for sc in page_resp.headers.get_list("set-cookie")]
            crawled_pages.append(
                CrawledPage(
                    url=str(page_resp.url),
                    status_code=page_resp.status_code,
                    title=p_html.title,
                    comments_count=len(p_html.comments),
                    forms_count=len(p_html.forms),
                    cookies=[c.name for c in p_cookies],
                )
            )
            text_sources[f"crawl_html:{url}"] = page_resp.text
            text_sources[f"crawl_headers:{url}"] = "\n".join(
                f"{k}: {v}" for k, v in page_resp.headers.items()
            )
            for sc in page_resp.headers.get_list("set-cookie"):
                text_sources[f"crawl_cookie:{url}:{sc.split('=', 1)[0].strip()}"] = sc
            for c in p_html.comments:
                if c not in html_analysis.comments:
                    html_analysis.comments.append(f"[{urlparse(url).path}] {c}")
            for form in p_html.forms:
                if form not in html_analysis.forms:
                    html_analysis.forms.append(form)
            for idx, inline_js in enumerate(p_html.inline_scripts, start=1):
                res = analyze_js(inline_js, f"inline-script#{idx} ({url})")
                if res.endpoints or res.source_map:
                    js_analyses.append(res)

    tokens = analyze_tokens(text_sources)
    flags = find_flags(text_sources, pattern=flag_regex)

    return TriageReport(
        target_url=target_url,
        headers=header_analysis,
        tokens=tokens,
        html=html_analysis,
        js_files=js_analyses,
        metadata_files=metadata_files,
        crawled_pages=crawled_pages,
        flags=flags,
        errors=errors,
    )
