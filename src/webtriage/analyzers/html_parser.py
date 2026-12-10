"""Static HTML parser for comments, forms, links, scripts (external + inline), and meta tags."""

from __future__ import annotations

from urllib.parse import urljoin

from bs4 import BeautifulSoup, Comment

from webtriage.client import is_same_origin
from webtriage.models import FormInfo, FormInput, HtmlAnalysis


def analyze_html(html: str, base_url: str) -> HtmlAnalysis:
    soup = BeautifulSoup(html, "lxml")

    title = soup.title.string.strip() if soup.title and soup.title.string else None

    comments = [
        c.strip()
        for c in soup.find_all(string=lambda t: isinstance(t, Comment))
        if c.strip()
    ]

    forms: list[FormInfo] = []
    for form in soup.find_all("form"):
        action = urljoin(base_url, form.get("action") or "")
        method = (form.get("method") or "GET").upper()
        inputs: list[FormInput] = []
        for inp in form.find_all(["input", "textarea", "select"]):
            inputs.append(
                FormInput(
                    name=inp.get("name"),
                    input_type=inp.get("type") or inp.name,
                    value=inp.get("value"),
                )
            )
        forms.append(FormInfo(action=action, method=method, inputs=inputs))

    internal_links: list[str] = []
    seen_links: set[str] = set()
    for tag in soup.find_all(["a", "link"], href=True):
        full = urljoin(base_url, tag["href"]).split("#")[0]
        if full and is_same_origin(base_url, full) and full not in seen_links:
            seen_links.add(full)
            internal_links.append(full)

    script_urls: list[str] = []
    seen_scripts: set[str] = set()
    inline_scripts: list[str] = []
    for script in soup.find_all("script"):
        src = script.get("src")
        if src:
            full = urljoin(base_url, src)
            if full and is_same_origin(base_url, full) and full not in seen_scripts:
                seen_scripts.add(full)
                script_urls.append(full)
        else:
            body = (script.string or script.get_text() or "").strip()
            if body:
                inline_scripts.append(body)

    meta_tags: dict[str, str] = {}
    for meta in soup.find_all("meta"):
        key = meta.get("name") or meta.get("property")
        content = meta.get("content")
        if key and content:
            meta_tags[str(key)] = str(content)

    return HtmlAnalysis(
        title=title,
        comments=comments,
        forms=forms,
        internal_links=internal_links,
        script_urls=script_urls,
        inline_scripts=inline_scripts,
        meta_tags=meta_tags,
    )
