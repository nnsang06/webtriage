"""CLI entry point for webtriage."""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from rich.console import Console

from webtriage.client import TriageHttpClient
from webtriage.config import (
    DEFAULT_CONCURRENCY,
    DEFAULT_FLAG_REGEX,
    DEFAULT_MAX_CRAWL_PAGES,
    DEFAULT_TIMEOUT,
)
from webtriage.reporters.markdown import render_markdown_report
from webtriage.reporters.terminal import render_terminal_report
from webtriage.runner import run_triage


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webtriage",
        description="Automated passive triage CLI for CTF Web challenges.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Run triage against a target CTF URL.")
    scan.add_argument("url", help="Target URL (e.g., http://localhost:5000)")
    scan.add_argument(
        "-o", "--output", default="triage_notes.md", help="Markdown output path"
    )
    scan.add_argument(
        "--json-out", default=None, help="Optional JSON report output path"
    )
    scan.add_argument(
        "--regex", default=DEFAULT_FLAG_REGEX, help="Custom CTF flag regex"
    )
    scan.add_argument(
        "--max-pages",
        type=int,
        default=DEFAULT_MAX_CRAWL_PAGES,
        help="Max same-origin internal pages to crawl at depth 1 (0 to disable)",
    )
    scan.add_argument(
        "--timeout", type=float, default=DEFAULT_TIMEOUT, help="HTTP timeout (seconds)"
    )
    scan.add_argument(
        "--concurrency", type=int, default=DEFAULT_CONCURRENCY, help="Max concurrent requests"
    )
    scan.add_argument(
        "--no-verify-tls", action="store_true", help="Disable TLS certificate verification"
    )
    return parser


async def _run_scan(args: argparse.Namespace) -> int:
    console = Console()
    async with TriageHttpClient(
        timeout=args.timeout,
        concurrency=args.concurrency,
        verify_tls=not args.no_verify_tls,
    ) as client:
        report = await run_triage(
            target_url=args.url,
            client=client,
            flag_regex=args.regex,
            max_crawl_pages=args.max_pages,
        )

    render_terminal_report(report, console=console)

    md_path = Path(args.output)
    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    console.print(f"\n[bold green]Saved Markdown notes:[/bold green] {md_path}")

    if args.json_out:
        json_path = Path(args.json_out)
        json_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[bold green]Saved JSON report:[/bold green] {json_path}")

    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return asyncio.run(_run_scan(args))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
