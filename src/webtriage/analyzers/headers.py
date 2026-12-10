"""HTTP response header, CSP, redirect-chain, cookie, and tech-stack analyzer."""

from __future__ import annotations

import httpx

from webtriage.config import SECURITY_HEADERS
from webtriage.models import CookieInfo, HeaderAnalysis, RedirectHop

COOKIE_TECH_HINTS = {
    "phpsessid": "PHP",
    "connect.sid": "Node.js / Express",
    "csrftoken": "Django",
    "sessionid": "Django",
    "jsessionid": "Java / Servlet",
    "asp.net_sessionid": "ASP.NET",
    "laravel_session": "PHP / Laravel",
    "_rails_session": "Ruby on Rails",
}

STANDARD_SKIP_HEADERS = {
    "content-type",
    "content-length",
    "date",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "location",
    "set-cookie",
}


def parse_set_cookie(header_value: str) -> CookieInfo:
    parts = [p.strip() for p in header_value.split(";") if p.strip()]
    name_val = parts[0] if parts else ""
    if "=" in name_val:
        name, val = name_val.split("=", 1)
    else:
        name, val = name_val, ""

    lower_attrs = [p.lower() for p in parts[1:]]
    http_only = "httponly" in lower_attrs
    secure = "secure" in lower_attrs
    same_site = None
    for attr in parts[1:]:
        if attr.lower().startswith("samesite="):
            same_site = attr.split("=", 1)[1].strip()
            break

    preview = val if len(val) <= 48 else f"{val[:45]}..."
    return CookieInfo(
        name=name.strip(),
        value_preview=preview,
        http_only=http_only,
        secure=secure,
        same_site=same_site,
    )


def analyze_csp(csp_value: str) -> list[str]:
    warnings: list[str] = []
    directives: dict[str, list[str]] = {}
    for raw_part in csp_value.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        tokens = part.split()
        directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]

    script_sources = directives.get("script-src", directives.get("default-src", []))
    if "'unsafe-inline'" in script_sources:
        warnings.append("CSP allows 'unsafe-inline' in script-src/default-src")
    if "'unsafe-eval'" in script_sources:
        warnings.append("CSP allows 'unsafe-eval' in script-src/default-src")
    if "*" in script_sources:
        warnings.append("CSP allows wildcard '*' in script-src/default-src")
    if "data:" in script_sources:
        warnings.append("CSP allows 'data:' URI in script-src/default-src")
    if "object-src" not in directives and "'none'" not in directives.get("default-src", []):
        warnings.append("CSP missing 'object-src' directive")
    if "base-uri" not in directives:
        warnings.append("CSP missing 'base-uri' directive")

    return warnings


def fingerprint_tech(
    server: str | None,
    powered_by: str | None,
    cookies: list[CookieInfo],
    html_text: str = "",
    meta_tags: dict[str, str] | None = None,
) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def _add(label: str) -> None:
        if label and label not in seen:
            seen.add(label)
            found.append(label)

    if server:
        _add(f"Server: {server}")
        low = server.lower()
        if "werkzeug" in low:
            _add("Python / Flask (Werkzeug)")
        elif "gunicorn" in low or "uvicorn" in low:
            _add("Python ASGI/WSGI")

    if powered_by:
        _add(f"X-Powered-By: {powered_by}")

    for c in cookies:
        cname = c.name.lower()
        if cname in COOKIE_TECH_HINTS:
            _add(COOKIE_TECH_HINTS[cname])
        if cname == "session" and (c.value_preview.startswith("eyJ") or c.value_preview.startswith(".eJ")):
            _add("Python / Flask (Signed Session Cookie)")

    if meta_tags and "generator" in meta_tags:
        _add(f"Generator: {meta_tags['generator']}")

    if "/_next/" in html_text:
        _add("Next.js")
    if "/wp-content/" in html_text:
        _add("WordPress")

    return found


def analyze_headers(response: httpx.Response) -> HeaderAnalysis:
    headers = response.headers
    present_security: dict[str, str] = {}
    missing_security: list[str] = []

    for h in SECURITY_HEADERS:
        if h in headers:
            present_security[h] = headers[h]
        else:
            missing_security.append(h)

    cors_warnings: list[str] = []
    acao = headers.get("Access-Control-Allow-Origin")
    acac = headers.get("Access-Control-Allow-Credentials", "").lower()
    if acao == "*":
        cors_warnings.append("Wildcard Access-Control-Allow-Origin: *")
        if acac == "true":
            cors_warnings.append("CORS allows wildcard origin with credentials=true")

    csp_warnings: list[str] = []
    if "Content-Security-Policy" in headers:
        csp_warnings = analyze_csp(headers["Content-Security-Policy"])

    raw_set_cookies = headers.get_list("set-cookie")
    cookies = [parse_set_cookie(sc) for sc in raw_set_cookies]

    redirect_chain: list[RedirectHop] = []
    all_cookies = list(cookies)
    for hop in response.history:
        hop_cookies = [parse_set_cookie(sc) for sc in hop.headers.get_list("set-cookie")]
        all_cookies.extend(hop_cookies)
        interesting = {
            k: v
            for k, v in hop.headers.items()
            if k.lower() not in STANDARD_SKIP_HEADERS
        }
        redirect_chain.append(
            RedirectHop(
                url=str(hop.url),
                status_code=hop.status_code,
                location=hop.headers.get("Location"),
                cookies=hop_cookies,
                interesting_headers=interesting,
            )
        )

    detected_tech = fingerprint_tech(
        server=headers.get("Server"),
        powered_by=headers.get("X-Powered-By"),
        cookies=all_cookies,
    )

    return HeaderAnalysis(
        status_code=response.status_code,
        final_url=str(response.url),
        server=headers.get("Server"),
        powered_by=headers.get("X-Powered-By"),
        security_headers=present_security,
        missing_security_headers=missing_security,
        cors_warnings=cors_warnings,
        csp_warnings=csp_warnings,
        cookies=cookies,
        redirect_chain=redirect_chain,
        detected_tech=detected_tech,
    )
