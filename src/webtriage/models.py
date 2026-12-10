"""Pydantic data models for triage results."""

from __future__ import annotations

from datetime import datetime, timezone
from pydantic import BaseModel, Field


class CookieInfo(BaseModel):
    name: str
    value_preview: str
    http_only: bool = False
    secure: bool = False
    same_site: str | None = None


class RedirectHop(BaseModel):
    url: str
    status_code: int
    location: str | None = None
    cookies: list[CookieInfo] = Field(default_factory=list)
    interesting_headers: dict[str, str] = Field(default_factory=dict)


class HeaderAnalysis(BaseModel):
    status_code: int
    final_url: str
    server: str | None = None
    powered_by: str | None = None
    security_headers: dict[str, str] = Field(default_factory=dict)
    missing_security_headers: list[str] = Field(default_factory=list)
    cors_warnings: list[str] = Field(default_factory=list)
    csp_warnings: list[str] = Field(default_factory=list)
    cookies: list[CookieInfo] = Field(default_factory=list)
    redirect_chain: list[RedirectHop] = Field(default_factory=list)
    detected_tech: list[str] = Field(default_factory=list)


class TokenFinding(BaseModel):
    source: str
    token_type: str
    raw_preview: str
    decoded: dict | str
    warnings: list[str] = Field(default_factory=list)


class FormInput(BaseModel):
    name: str | None = None
    input_type: str = "text"
    value: str | None = None


class FormInfo(BaseModel):
    action: str
    method: str = "GET"
    inputs: list[FormInput] = Field(default_factory=list)


class HtmlAnalysis(BaseModel):
    title: str | None = None
    comments: list[str] = Field(default_factory=list)
    forms: list[FormInfo] = Field(default_factory=list)
    internal_links: list[str] = Field(default_factory=list)
    script_urls: list[str] = Field(default_factory=list)
    inline_scripts: list[str] = Field(default_factory=list)
    meta_tags: dict[str, str] = Field(default_factory=dict)


class JsFileAnalysis(BaseModel):
    url: str
    endpoints: list[str] = Field(default_factory=list)
    source_map: str | None = None


class MetadataFile(BaseModel):
    path: str
    status_code: int
    interesting_lines: list[str] = Field(default_factory=list)
    preview: str = ""


class CrawledPage(BaseModel):
    url: str
    status_code: int
    title: str | None = None
    comments_count: int = 0
    forms_count: int = 0
    cookies: list[str] = Field(default_factory=list)


class FlagMatch(BaseModel):
    source: str
    match: str


class TriageReport(BaseModel):
    target_url: str
    scanned_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    headers: HeaderAnalysis
    tokens: list[TokenFinding] = Field(default_factory=list)
    html: HtmlAnalysis = Field(default_factory=HtmlAnalysis)
    js_files: list[JsFileAnalysis] = Field(default_factory=list)
    metadata_files: list[MetadataFile] = Field(default_factory=list)
    crawled_pages: list[CrawledPage] = Field(default_factory=list)
    flags: list[FlagMatch] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
