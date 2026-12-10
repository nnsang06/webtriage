"""Default configuration constants for webtriage."""

DEFAULT_TIMEOUT = 10.0
DEFAULT_CONCURRENCY = 5
DEFAULT_MAX_JS_FILES = 15
DEFAULT_MAX_CRAWL_PAGES = 5
DEFAULT_USER_AGENT = "webtriage/0.2.0 (CTF Recon CLI)"
DEFAULT_FLAG_REGEX = r"(?i)(?:ctf|flag|htb|picoctf)\{[^{}\r\n]{1,200}\}"

WELL_KNOWN_PATHS = (
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
    "/.well-known/openid-configuration",
)

JSON_SPEC_PATHS = {
    "/openapi.json",
    "/swagger.json",
    "/.well-known/openid-configuration",
}

SECURITY_HEADERS = (
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Access-Control-Allow-Origin",
    "Access-Control-Allow-Credentials",
)

STATIC_ASSET_EXTENSIONS = (
    ".css",
    ".js",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".map",
    ".pdf",
    ".zip",
)
