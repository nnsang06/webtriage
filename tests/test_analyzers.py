"""Unit and integration tests for webtriage v0.2.0."""

from __future__ import annotations

import asyncio
import base64
import json
import unittest
import zlib

import httpx

from webtriage.analyzers.flag_matcher import find_flags
from webtriage.analyzers.headers import analyze_csp, analyze_headers
from webtriage.analyzers.html_parser import analyze_html
from webtriage.analyzers.js_inspector import analyze_js
from webtriage.analyzers.tokens import analyze_tokens
from webtriage.client import TriageHttpClient
from webtriage.reporters.markdown import render_markdown_report
from webtriage.runner import run_triage


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _make_jwt(header: dict, payload: dict, sig: str = "sig") -> str:
    h = _b64u(json.dumps(header, separators=(",", ":")).encode())
    p = _b64u(json.dumps(payload, separators=(",", ":")).encode())
    return f"{h}.{p}.{sig}"


def _make_flask_compressed(payload: dict) -> str:
    comp = zlib.compress(json.dumps(payload, separators=(",", ":")).encode())
    return f".{_b64u(comp)}.Z1abcQ.fake_hmac_sig"


class TestAnalyzers(unittest.TestCase):
    def test_analyze_headers_csp_and_tech(self) -> None:
        resp = httpx.Response(
            200,
            request=httpx.Request("GET", "https://ctf.local/"),
            headers=[
                ("Server", "Werkzeug/3.0.1"),
                ("Access-Control-Allow-Origin", "*"),
                ("Access-Control-Allow-Credentials", "true"),
                ("Content-Security-Policy", "default-src 'self' 'unsafe-inline' *"),
                ("Set-Cookie", "PHPSESSID=abc123; HttpOnly; SameSite=Lax"),
            ],
        )
        res = analyze_headers(resp)
        self.assertEqual(res.server, "Werkzeug/3.0.1")
        self.assertEqual(len(res.cors_warnings), 2)
        self.assertTrue(any("unsafe-inline" in w for w in res.csp_warnings))
        self.assertTrue(any("base-uri" in w for w in res.csp_warnings))
        self.assertIn("PHP", res.detected_tech)
        self.assertIn("Python / Flask (Werkzeug)", res.detected_tech)

    def test_analyze_tokens_jwt_flask_php_base64(self) -> None:
        jwt_none = _make_jwt({"alg": "none", "typ": "JWT"}, {"user": "guest"}, sig="")
        flask_comp = _make_flask_compressed({"user": "alice", "is_admin": False})
        php_ser = 'O:4:"User":1:{s:4:"role";s:5:"guest";}'
        b64_tok = base64.b64encode(b"debug_secret=hello_ctf").decode()

        findings = analyze_tokens(
            {
                "cookie:jwt": jwt_none,
                "cookie:session": flask_comp,
                "cookie:prefs": php_ser,
                "html_comment": b64_tok,
            }
        )
        types = {f.token_type for f in findings}
        self.assertIn("JWT", types)
        self.assertIn("Flask Session (zlib)", types)
        self.assertIn("PHP Serialized", types)
        self.assertIn("Base64", types)

        jwt_f = next(f for f in findings if f.token_type == "JWT")
        self.assertTrue(any("alg=none" in w for w in jwt_f.warnings))

    def test_analyze_html_inline_js_and_external_js(self) -> None:
        html = """
        <html>
          <head><title>Login</title></head>
          <body>
            <!-- TODO: remove /admin-debug -->
            <form action="/login" method="post">
              <input type="text" name="username" />
              <input type="hidden" name="role" value="user" />
            </form>
            <script>fetch("/api/inline-secret");</script>
            <script src="/static/app.js"></script>
          </body>
        </html>
        """
        parsed = analyze_html(html, "http://ctf.local/")
        self.assertEqual(parsed.title, "Login")
        self.assertEqual(len(parsed.inline_scripts), 1)
        inline_js_res = analyze_js(parsed.inline_scripts[0], "inline")
        self.assertIn("/api/inline-secret", inline_js_res.endpoints)

    def test_csp_parser_direct(self) -> None:
        warns = analyze_csp("script-src 'self' 'unsafe-eval' data:")
        self.assertTrue(any("unsafe-eval" in w for w in warns))
        self.assertTrue(any("data:" in w for w in warns))

    def test_flag_matcher(self) -> None:
        flags = find_flags({"html": "<!-- CTF{unit_test_ok} -->"})
        self.assertEqual(len(flags), 1)
        self.assertEqual(flags[0].match, "CTF{unit_test_ok}")

    def test_end_to_end_v2_features(self) -> None:
        flask_cookie = _make_flask_compressed({"role": "member"})

        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/start":
                return httpx.Response(
                    302,
                    headers={
                        "Location": "/home",
                        "X-Redirect-Flag": "CTF{redirect_hop_flag}",
                        "Set-Cookie": f"session={flask_cookie}; HttpOnly",
                    },
                )
            if path == "/home":
                return httpx.Response(
                    200,
                    headers={
                        "Server": "Werkzeug/3.0.1",
                        "Content-Security-Policy": "script-src 'unsafe-inline'",
                    },
                    text=(
                        "<html><head><title>Home</title></head><body>"
                        "<a href='/panel'>Panel</a>"
                        "<script>const ep = '/api/from-inline';</script>"
                        "</body></html>"
                    ),
                )
            if path == "/panel":
                return httpx.Response(
                    200,
                    text="<html><head><title>Panel</title></head><!-- CTF{crawled_page_flag} --></html>",
                )
            if path == "/openapi.json":
                return httpx.Response(
                    200,
                    text=json.dumps({"openapi": "3.0.0", "paths": {"/api/v1/admin": {}}}),
                )
            if path == "/robots.txt":
                return httpx.Response(200, text="User-agent: *\nDisallow: /hidden\n")
            if path == "/hidden":
                return httpx.Response(200, text="<html><title>Hidden</title></html>")
            return httpx.Response(404)

        async def _run() -> None:
            transport = httpx.MockTransport(handler)
            async with TriageHttpClient(transport=transport) as client:
                report = await run_triage("http://ctf.local/start", client=client, max_crawl_pages=5)

            flag_vals = {f.match for f in report.flags}
            self.assertIn("CTF{redirect_hop_flag}", flag_vals)
            self.assertIn("CTF{crawled_page_flag}", flag_vals)
            self.assertEqual(len(report.headers.redirect_chain), 1)
            self.assertTrue(any(t.token_type == "Flask Session (zlib)" for t in report.tokens))
            self.assertTrue(any("/api/from-inline" in js.endpoints for js in report.js_files))
            self.assertTrue(any(m.path == "/openapi.json" for m in report.metadata_files))
            self.assertTrue(any(p.url.endswith("/panel") for p in report.crawled_pages))
            self.assertTrue(any(p.url.endswith("/hidden") for p in report.crawled_pages))

            md = render_markdown_report(report)
            self.assertIn("## Redirect Chain", md)
            self.assertIn("## Depth-1 Crawled Pages", md)
            self.assertIn("/openapi.json", md)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
