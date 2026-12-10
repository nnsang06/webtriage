"""Rich terminal reporter for TriageReport."""

from __future__ import annotations

import json
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from webtriage.models import TriageReport


def render_terminal_report(report: TriageReport, console: Console | None = None) -> None:
    con = console or Console()

    tech_str = ", ".join(report.headers.detected_tech) if report.headers.detected_tech else "N/A"
    con.print(
        Panel.fit(
            f"[bold cyan]Target:[/bold cyan] {report.headers.final_url}\n"
            f"[bold cyan]Status:[/bold cyan] {report.headers.status_code} | "
            f"[bold cyan]Redirects:[/bold cyan] {len(report.headers.redirect_chain)}\n"
            f"[bold cyan]Tech Stack:[/bold cyan] {tech_str}",
            title="[bold green]webtriage v0.2 Summary[/bold green]",
        )
    )

    if report.flags:
        flag_table = Table(title="Potential Flag Matches", style="bold red")
        flag_table.add_column("Source", style="cyan")
        flag_table.add_column("Match", style="bold yellow")
        for f in report.flags:
            flag_table.add_row(f.source, f.match)
        con.print(flag_table)

    if report.headers.redirect_chain:
        red_table = Table(title="Redirect Chain")
        red_table.add_column("Status", style="yellow")
        red_table.add_column("URL", style="cyan")
        red_table.add_column("Location")
        red_table.add_column("Cookies")
        for hop in report.headers.redirect_chain:
            red_table.add_row(
                str(hop.status_code),
                hop.url,
                hop.location or "-",
                ", ".join(c.name for c in hop.cookies) or "-",
            )
        con.print(red_table)

    if report.headers.csp_warnings or report.headers.cors_warnings:
        con.print("[bold yellow]Header Warnings:[/bold yellow]")
        for w in report.headers.cors_warnings + report.headers.csp_warnings:
            con.print(f"  - {escape(w)}")

    if report.tokens:
        tok_table = Table(title="Decoded Tokens & Encodings")
        tok_table.add_column("Type", style="magenta")
        tok_table.add_column("Source", style="cyan")
        tok_table.add_column("Decoded")
        tok_table.add_column("Warnings", style="yellow")
        for t in report.tokens:
            dec = json.dumps(t.decoded, ensure_ascii=False) if isinstance(t.decoded, dict) else str(t.decoded)
            tok_table.add_row(t.token_type, t.source, dec[:80], "; ".join(t.warnings) or "-")
        con.print(tok_table)

    if report.html.comments:
        con.print(f"[bold]HTML Comments ({len(report.html.comments)}):[/bold]")
        for c in report.html.comments[:10]:
            con.print(f"  [dim]<!-- {escape(c)} -->[/dim]")

    if report.html.forms:
        form_table = Table(title="HTML Forms")
        form_table.add_column("Method", style="green")
        form_table.add_column("Action", style="cyan")
        form_table.add_column("Inputs")
        for form in report.html.forms:
            inps = ", ".join(f"{i.name or '?'}({i.input_type})" for i in form.inputs)
            form_table.add_row(form.method, form.action, inps or "-")
        con.print(form_table)

    if report.metadata_files:
        con.print("[bold]Well-Known Metadata & API Specs:[/bold]")
        for m in report.metadata_files:
            con.print(f"  [green]{m.path}[/green] (HTTP {m.status_code}) - {len(m.interesting_lines)} items")

    if report.crawled_pages:
        crawl_table = Table(title="Depth-1 Crawled Pages")
        crawl_table.add_column("Status", style="green")
        crawl_table.add_column("URL", style="cyan")
        crawl_table.add_column("Title")
        crawl_table.add_column("Comments/Forms")
        for p in report.crawled_pages:
            crawl_table.add_row(
                str(p.status_code),
                p.url,
                p.title or "-",
                f"{p.comments_count}/{p.forms_count}",
            )
        con.print(crawl_table)
