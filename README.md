# webtriage (v0.2.0)

Fast, non-destructive Python CLI for **CTF Web Challenge Triage**. Automates the first 5 minutes of passive recon: redirect-chain inspection, HTTP header & CSP/CORS auditing, tech-stack fingerprinting, JWT/Flask/PHP-serialized/Base64/Hex token decoding, static HTML & inline/external JS parsing, public API spec & metadata checks, lightweight depth-1 crawling, CTF flag regex matching, and Markdown/JSON export.

## Features

- **Async HTTP Pipeline & Redirect History (`httpx`)**: Inspects intermediate `301`/`302` redirect hops (headers, cookies, flags) alongside the final response.
- **Header, CSP, CORS & Cookie Auditing**: Checks missing security headers, wildcard CORS, cookie flags (`HttpOnly`, `Secure`, `SameSite`), and parses `Content-Security-Policy` for `unsafe-inline`, `unsafe-eval`, wildcard sources, and missing `base-uri`/`object-src`.
- **Tech-Stack Fingerprinting**: Infers backend/frontend stack from headers, cookie names (`PHPSESSID`, `connect.sid`, `csrftoken`, `JSESSIONID`, Flask sessions), meta tags, and static asset patterns.
- **Token & Encoding Decoder**: Automatically decodes JWTs (including unsigned `alg: none`), Flask session cookies (plain & zlib-compressed `.eJ...`), PHP serialized strings, Base64, and Hex.
- **Static HTML, Inline JS & External JS Inspector**: Extracts `<!-- comments -->`, `<form>` definitions and hidden inputs, internal links, inline `<script>` blocks, external same-origin JS endpoints, and `sourceMappingURL` references.
- **Metadata & Public API Specs**: Checks `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, `/openapi.json`, `/swagger.json`, `/api-docs`, and `/.well-known/openid-configuration`.
- **Lightweight Depth-1 Crawl**: Optionally visits up to `--max-pages` same-origin internal links and `robots.txt` paths to surface secondary forms, comments, tokens, and flags.
- **Writeup-Ready Export**: Colorized terminal summary (`rich`) plus `triage_notes.md` and optional JSON output.

## Installation

```bash
git clone https://github.com/nnsang06/webtriage
cd webtriage
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

Or run via Docker:

```bash
docker build -t webtriage .
docker run --rm -v "$(pwd):/work" -w /work webtriage scan http://host.docker.internal:5000
```

## Usage

```bash
# Basic triage scan (depth-1 crawl up to 5 internal pages, outputs triage_notes.md)
webtriage scan http://localhost:5000

# Custom flag regex, crawl limit, and JSON export
webtriage scan https://challenge.ctf.local --max-pages 10 --regex "MYCTF\{[^}]+\}" -o notes.md --json-out report.json
```

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Ethical Disclaimer

This tool is designed strictly for **authorized Capture The Flag (CTF) competitions, educational labs, and security assessments with explicit permission**. It performs passive inspection and standard metadata requests only. Do not use it against targets without authorization.
