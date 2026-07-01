"""Render PreflightReport to console / json / markdown."""

from __future__ import annotations

import json
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .models import SEVERITY_ORDER, PreflightReport, Severity

SEVERITY_STYLE = {
    Severity.OK: "green",
    Severity.INFO: "cyan",
    Severity.WARN: "yellow",
    Severity.ERROR: "red",
    Severity.CRITICAL: "bold red",
}


def render_console(
    report: PreflightReport, console: Console | None = None, quiet: bool = False
) -> None:
    console = console or Console()
    threshold = SEVERITY_ORDER[Severity.WARN] if quiet else -1

    summary = Table(title="kubespray-preflight summary", show_lines=False)
    summary.add_column("check")
    summary.add_column("worst", justify="center")
    summary.add_column("findings", justify="right")
    summary.add_column("ms", justify="right")
    summary.add_column("status")
    for r in report.results:
        sev = r.worst_severity
        summary.add_row(
            r.name,
            f"[{SEVERITY_STYLE[sev]}]{sev.value}[/]",
            str(len(r.findings)),
            str(r.duration_ms),
            "skipped" if r.skipped else ("error" if r.error else "ok"),
        )
    console.print(summary)

    for r in report.results:
        visible = [f for f in r.findings if SEVERITY_ORDER[f.severity] >= threshold]
        if not visible and not r.error:
            continue
        body_lines = []
        if r.error:
            body_lines.append(f"[red]error: {r.error}[/]")
        for f in visible:
            style = SEVERITY_STYLE[f.severity]
            body_lines.append(f"[{style}]{f.severity.value.upper():<8}[/] {f.title}")
            if f.detail:
                for line in f.detail.splitlines():
                    body_lines.append(f"           {line}")
            if f.location:
                body_lines.append(f"           [dim]@ {f.location}[/]")
            if f.suggestion:
                body_lines.append(f"           [dim]→ {f.suggestion}[/]")
        console.print(
            Panel(
                "\n".join(body_lines),
                title=f"[bold]{r.name}[/]",
                title_align="left",
                border_style=SEVERITY_STYLE[r.worst_severity],
            )
        )

    overall = report.worst_severity
    console.print(
        Panel(
            f"overall: [{SEVERITY_STYLE[overall]}]{overall.value}[/]",
            title="result",
            border_style=SEVERITY_STYLE[overall],
        )
    )


def write_json(report: PreflightReport, path: Path) -> None:
    path.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")


def write_markdown(report: PreflightReport, path: Path) -> None:
    lines: list[str] = ["# kubespray-preflight report", ""]
    lines.append(f"- kubespray: `{report.kubespray_path}`")
    lines.append(f"- started: {report.started_at.isoformat()}")
    if report.finished_at:
        lines.append(f"- finished: {report.finished_at.isoformat()}")
    lines.append(f"- overall: **{report.worst_severity.value}**")
    lines.append("")
    lines.append("| check | worst | findings | ms | status |")
    lines.append("|---|---|---:|---:|---|")
    for r in report.results:
        status = "skipped" if r.skipped else ("error" if r.error else "ok")
        lines.append(
            f"| {r.name} | {r.worst_severity.value} | {len(r.findings)} | {r.duration_ms} | {status} |"
        )
    lines.append("")
    for r in report.results:
        if not r.findings and not r.error:
            continue
        lines.append(f"## {r.name}")
        if r.error:
            lines.append(f"> error: `{r.error}`")
        for f in r.findings:
            lines.append(f"### {f.severity.value.upper()} — {f.title}")
            if f.location:
                lines.append(f"`{f.location}`")
            if f.detail:
                lines.append("```")
                lines.append(f.detail)
                lines.append("```")
            if f.suggestion:
                lines.append(f"_suggestion_: {f.suggestion}")
            lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
