"""Markdown writeup notes exporter."""

from __future__ import annotations

import json

from webtriage.models import TriageReport


def render_markdown_report(report: TriageReport) -> str:
    lines: list[str] = [
        f"# CTF Web Triage Notes: `{report.target_url}`",
        "",
        f"- **Final URL:** {report.headers.final_url}",
        f"- **Status Code:** {report.headers.status_code}",
        f"- **Scanned At (UTC):** {report.scanned_at}",
        f"- **Detected Tech:** {', '.join(f'`{t}`' for t in report.headers.detected_tech) or 'N/A'}",
        "",
    ]

    if report.flags:
        lines.append("## Potential Flags Found")
        for f in report.flags:
            lines.append(f"- `{f.match}` (source: `{f.source}`)")
        lines.append("")

    if report.headers.redirect_chain:
        lines.append("## Redirect Chain")
        for hop in report.headers.redirect_chain:
            cookies_str = ", ".join(f"`{c.name}`" for c in hop.cookies) or "none"
            lines.append(
                f"- `HTTP {hop.status_code}` `{hop.url}` -> `{hop.location or 'N/A'}` (Cookies: {cookies_str})"
            )
        lines.append("")

    lines.append("## Security Headers, CSP & CORS")
    if report.headers.security_headers:
        for k, v in report.headers.security_headers.items():
            lines.append(f"- **{k}:** `{v}`")
    if report.headers.missing_security_headers:
        lines.append(
            f"- **Missing:** {', '.join(f'`{h}`' for h in report.headers.missing_security_headers)}"
        )
    for warn in report.headers.cors_warnings + report.headers.csp_warnings:
        lines.append(f"- **Warning:** {warn}")
    lines.append("")

    if report.headers.cookies:
        lines.append("## Cookies")
        for c in report.headers.cookies:
            lines.append(
                f"- `{c.name}` = `{c.value_preview}` "
                f"(HttpOnly={c.http_only}, Secure={c.secure}, SameSite={c.same_site})"
            )
        lines.append("")

    if report.tokens:
        lines.append("## Decoded Tokens & Encodings")
        for t in report.tokens:
            dec = json.dumps(t.decoded, ensure_ascii=False) if isinstance(t.decoded, dict) else t.decoded
            lines.append(f"- **[{t.token_type}]** from `{t.source}` -> `{dec}`")
            for w in t.warnings:
                lines.append(f"  - Warning: {w}")
        lines.append("")

    lines.append("## HTML Recon")
    lines.append(f"- **Title:** {report.html.title or 'N/A'}")
    if report.html.comments:
        lines.append("### HTML Comments")
        for c in report.html.comments:
            lines.append(f"- `<!-- {c} -->`")
    if report.html.forms:
        lines.append("### Forms")
        for form in report.html.forms:
            inps = ", ".join(f"`{i.name or '?'}:{i.input_type}`" for i in form.inputs)
            lines.append(f"- `{form.method} {form.action}` | Inputs: {inps or 'none'}")
    if report.html.internal_links:
        lines.append("### Internal Links")
        for link in report.html.internal_links:
            lines.append(f"- {link}")
    lines.append("")

    if report.js_files:
        lines.append("## JavaScript Inspection (External & Inline)")
        for js in report.js_files:
            lines.append(f"### `{js.url}`")
            if js.source_map:
                lines.append(f"- **Source Map:** `{js.source_map}`")
            if js.endpoints:
                lines.append("- **Extracted Endpoints:**")
                for ep in js.endpoints:
                    lines.append(f"  - `{ep}`")
        lines.append("")

    if report.metadata_files:
        lines.append("## Well-Known Metadata & API Specs")
        for m in report.metadata_files:
            lines.append(f"### `{m.path}` (HTTP {m.status_code})")
            for item in m.interesting_lines:
                lines.append(f"- `{item}`")
        lines.append("")

    if report.crawled_pages:
        lines.append("## Depth-1 Crawled Pages")
        for p in report.crawled_pages:
            lines.append(
                f"- `HTTP {p.status_code}` {p.url} (Title: `{p.title or 'N/A'}`, "
                f"Comments: {p.comments_count}, Forms: {p.forms_count})"
            )
        lines.append("")

    return "\n".join(lines).strip() + "\n"
