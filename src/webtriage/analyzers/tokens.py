"""Token and encoding detector/decoder (JWT, Flask session, PHP serialized, Base64, Hex)."""

from __future__ import annotations

import base64
import json
import re
import zlib
from urllib.parse import unquote

from webtriage.models import TokenFinding

JWT_RE = re.compile(
    r"(?:^|(?<=[^A-Za-z0-9_-]))(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*)(?=$|[^A-Za-z0-9_-])"
)
FLASK_COMPRESSED_RE = re.compile(
    r"(?:^|(?<=[^A-Za-z0-9_.-]))(\.eJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)(?=$|[^A-Za-z0-9_-])"
)
PHP_SERIALIZED_RE = re.compile(
    r'((?:O:\d+:"[^"]+":\d+:\{[^\r\n]{0,300}\})|(?:a:\d+:\{[^\r\n]{0,300}\}))'
)
BASE64_RE = re.compile(
    r"(?:^|(?<=[^A-Za-z0-9+/=]))([A-Za-z0-9+/]{12,}={0,2})(?=$|[^A-Za-z0-9+/=])"
)
HEX_RE = re.compile(r"\b([0-9a-fA-F]{16,})\b")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _decode_jwt_or_flask(token: str, source: str) -> TokenFinding | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        first = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    except Exception:
        return None

    preview = token if len(token) <= 48 else f"{token[:45]}..."

    # Try JWT (part 1 is also JSON)
    try:
        second = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        if isinstance(first, dict) and isinstance(second, dict):
            warnings: list[str] = []
            alg = str(first.get("alg", "")).lower()
            if alg == "none":
                warnings.append("JWT uses alg=none (unsigned token)")
            if "exp" not in second:
                warnings.append("JWT payload has no 'exp' claim")
            return TokenFinding(
                source=source,
                token_type="JWT",
                raw_preview=preview,
                decoded={"header": first, "payload": second},
                warnings=warnings,
            )
    except Exception:
        pass

    # Otherwise, likely an uncompressed Flask/itsdangerous signed session cookie
    if isinstance(first, dict):
        return TokenFinding(
            source=source,
            token_type="Flask Session",
            raw_preview=preview,
            decoded=first,
            warnings=["Client-side signed Flask session (payload is readable without secret key)"],
        )
    return None


def _decode_compressed_flask(token: str, source: str) -> TokenFinding | None:
    parts = token.lstrip(".").split(".")
    if len(parts) != 3:
        return None
    try:
        raw = zlib.decompress(_b64url_decode(parts[0]))
        payload = json.loads(raw.decode("utf-8"))
    except Exception:
        return None

    preview = token if len(token) <= 48 else f"{token[:45]}..."
    return TokenFinding(
        source=source,
        token_type="Flask Session (zlib)",
        raw_preview=preview,
        decoded=payload if isinstance(payload, dict) else str(payload),
        warnings=["Compressed Flask session cookie (payload is readable without secret key)"],
    )


def _is_printable_text(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 4:
        return None
    if all(ch.isprintable() or ch in "\r\n\t" for ch in text):
        return text
    return None


def analyze_tokens(sources: dict[str, str]) -> list[TokenFinding]:
    findings: list[TokenFinding] = []
    seen: set[tuple[str, str]] = set()

    for source_name, content in sources.items():
        if not content:
            continue
        text = unquote(content)

        for match in FLASK_COMPRESSED_RE.findall(text):
            key = (source_name, match)
            if key in seen:
                continue
            finding = _decode_compressed_flask(match, source_name)
            if finding:
                seen.add(key)
                findings.append(finding)

        for match in JWT_RE.findall(text):
            key = (source_name, match)
            if key in seen:
                continue
            finding = _decode_jwt_or_flask(match, source_name)
            if finding:
                seen.add(key)
                findings.append(finding)

        for match in PHP_SERIALIZED_RE.findall(text):
            key = (source_name, match)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                TokenFinding(
                    source=source_name,
                    token_type="PHP Serialized",
                    raw_preview=match[:60] + ("..." if len(match) > 60 else ""),
                    decoded=match,
                    warnings=["PHP serialized data detected (review for unsafe deserialization)"],
                )
            )

        for match in BASE64_RE.findall(text):
            if match.startswith("eyJ") and "." in text:
                continue
            key = (source_name, match)
            if key in seen:
                continue
            try:
                raw = base64.b64decode(match, validate=True)
            except Exception:
                continue
            decoded_text = _is_printable_text(raw)
            if decoded_text:
                seen.add(key)
                warnings: list[str] = []
                if PHP_SERIALIZED_RE.search(decoded_text):
                    warnings.append("Decoded Base64 contains PHP serialized data")
                findings.append(
                    TokenFinding(
                        source=source_name,
                        token_type="Base64",
                        raw_preview=match[:45] + ("..." if len(match) > 45 else ""),
                        decoded=decoded_text,
                        warnings=warnings,
                    )
                )

        for match in HEX_RE.findall(text):
            if len(match) % 2 != 0:
                continue
            key = (source_name, match)
            if key in seen:
                continue
            try:
                raw = bytes.fromhex(match)
            except ValueError:
                continue
            decoded_text = _is_printable_text(raw)
            if decoded_text:
                seen.add(key)
                findings.append(
                    TokenFinding(
                        source=source_name,
                        token_type="Hex",
                        raw_preview=match[:45] + ("..." if len(match) > 45 else ""),
                        decoded=decoded_text,
                    )
                )

    return findings
