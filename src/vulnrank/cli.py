"""Command-line interface (typer). PLUMBING.

vulnrank scan PATH [--format table|markdown|json|sarif] [--output FILE] [--baseline]
                   [--as-of YYYY-MM-DD] [--offline] [--pip-audit | --pip-audit-json FILE]
                   [--nvd] [--include-dev] [--symbols FILE] [--top N] [--fail-on-kev]
vulnrank deps PATH        list the dependencies vulnrank found and how
vulnrank cache-clear      delete cached API responses
vulnrank eval CORPUS      run the evaluation corpus (clones repos; needs network + git)
"""

from __future__ import annotations

import logging
import os
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from vulnrank import __version__
from vulnrank.cache import DiskCache
from vulnrank.config import load_settings
from vulnrank.deps import discover_dependencies

app = typer.Typer(
    add_completion=False, help="Rank Python dependency vulnerabilities by real-world risk."
)
console = Console()


class Format(StrEnum):
    table = "table"
    markdown = "markdown"
    json = "json"
    sarif = "sarif"


def _version(value: bool) -> None:
    if value:
        console.print(f"vulnrank {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Debug logging.")] = False,
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show version.")
    ] = False,
) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )


@app.command()
def scan(
    path: Annotated[Path, typer.Argument(exists=True, file_okay=False, help="Project directory.")],
    fmt: Annotated[Format, typer.Option("--format", "-f")] = Format.table,
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Write to file.")] = None,
    baseline: Annotated[
        bool, typer.Option(help="Rank by CVSS only (the evaluation baseline).")
    ] = False,
    as_of: Annotated[
        str | None, typer.Option(help="Use EPSS/KEV as of this date (YYYY-MM-DD).")
    ] = None,
    offline: Annotated[
        bool, typer.Option(help="Use the cache only; fail if data is missing.")
    ] = False,
    pip_audit: Annotated[
        bool, typer.Option("--pip-audit", help="Collect advisories with pip-audit.")
    ] = False,
    pip_audit_json: Annotated[
        Path | None, typer.Option(help="Use an existing pip-audit JSON file.")
    ] = None,
    nvd: Annotated[
        bool, typer.Option(help="Fill missing CVSS from NVD (slow without a key).")
    ] = False,
    include_dev: Annotated[bool, typer.Option(help="Include dev dependency groups.")] = False,
    symbols: Annotated[Path | None, typer.Option(help="Extra symbols.toml to use.")] = None,
    no_reachability: Annotated[bool, typer.Option("--no-reachability")] = False,
    top: Annotated[int | None, typer.Option(help="Show only the top N findings.")] = None,
    requirements: Annotated[
        Path | None,
        typer.Option(help="Requirements file to read, relative to PATH, instead of searching."),
    ] = None,
    fail_on_kev: Annotated[
        bool, typer.Option(help="Exit 1 if any finding is in CISA KEV.")
    ] = False,
) -> None:
    """Scan a project and print a ranked, explained fix list."""
    import httpx

    from vulnrank.clients import OfflineError
    from vulnrank.output import clean
    from vulnrank.output.json_out import render_json
    from vulnrank.output.markdown import render_markdown
    from vulnrank.output.sarif import render_sarif, repository_root
    from vulnrank.output.table import render_table
    from vulnrank.pipeline import scan as run_scan

    if offline:
        os.environ["VULNRANK_OFFLINE"] = "1"
    settings = load_settings()
    try:
        report = run_scan(
            path,
            settings,
            ranking="cvss-baseline" if baseline else "vulnrank",
            as_of=as_of,
            use_pip_audit=pip_audit,
            pip_audit_json=pip_audit_json,
            use_nvd=nvd,
            include_dev=include_dev,
            symbol_db_path=symbols,
            reachability=not no_reachability,
            deps_file=requirements,
        )
    except OfflineError as exc:
        typer.echo(f"error: {exc}. Run once without --offline to fill the cache.", err=True)
        raise typer.Exit(code=2) from exc
    except httpx.HTTPError as exc:
        typer.echo(f"error: a data source did not answer: {clean(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    except (ValueError, FileNotFoundError) as exc:  # InputError, bad date, bad JSON
        typer.echo(f"error: {clean(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    if fmt is not Format.table or output is not None:
        for w in report.warnings:  # the report may go to a file nobody opens
            typer.echo(f"warning: {clean(w)}", err=True)
    if fmt is Format.table and output is None:
        render_table(report, top=top, console=console)
    else:
        if fmt is Format.markdown:
            text = render_markdown(report, top=top)
        elif fmt is Format.sarif:
            text = render_sarif(report, path, repository_root(path))
        elif fmt is Format.json:
            text = render_json(report)
        else:
            from io import StringIO

            buf = Console(file=StringIO(), width=160)
            render_table(report, top=top, console=buf)
            text = buf.file.getvalue()  # type: ignore[attr-defined]
        if output:
            output.write_text(text, encoding="utf-8")
            console.print(f"wrote {output}")
        else:
            typer.echo(text)
    if fail_on_kev and any(sf.finding.kev for sf in report.findings):
        raise typer.Exit(code=1)


@app.command()
def deps(
    path: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
    include_dev: Annotated[bool, typer.Option(help="Include dev dependency groups.")] = False,
) -> None:
    """Show the dependencies vulnrank would audit."""
    from vulnrank.files import InputError
    from vulnrank.output import clean

    try:
        result = discover_dependencies(path, include_dev=include_dev)
    except InputError as exc:
        typer.echo(f"error: {clean(str(exc))}", err=True)
        raise typer.Exit(code=2) from exc
    typer.echo(f"source: {result.source}")
    for d in sorted(result.dependencies, key=lambda d: (d.depth or 99, d.key)):
        via = " <- " + " <- ".join(reversed(d.via[:-1])) if len(d.via) > 1 else ""
        typer.echo(clean(f"{d.key}=={d.version}  {d.kind.value} depth={d.depth}{via}"))
    for w in result.warnings:
        typer.echo(f"warning: {clean(w)}", err=True)


@app.command("cache-clear")
def cache_clear(
    namespace: Annotated[
        str | None, typer.Option(help="osv-vuln, osv-batch, epss, kev, nvd")
    ] = None,
) -> None:
    """Delete cached API responses."""
    settings = load_settings()
    n = DiskCache(settings.cache_dir).clear(namespace)
    typer.echo(f"removed {n} cached entries from {settings.cache_dir}")


@app.command("eval")
def evaluate(
    corpus: Annotated[Path, typer.Argument(exists=True, dir_okay=False)] = Path("eval/corpus.toml"),
    workdir: Annotated[Path, typer.Option()] = Path("data/raw/repos"),
    outdir: Annotated[Path, typer.Option()] = Path("data/processed/eval"),
    epss_dir: Annotated[Path, typer.Option(help="Dated EPSS CSVs.")] = Path("data/raw/epss"),
) -> None:
    """Fetch each pinned repo and save its three rankings; scripts/compute_metrics.py reads them."""
    from vulnrank.evaluation.corpus import load_corpus
    from vulnrank.evaluation.harness import run_repo

    repos = [r for r in load_corpus(corpus) if r.is_pinned]
    if not repos:
        typer.echo("No pinned repos in corpus (commit must be a 40-char SHA).", err=True)
        raise typer.Exit(code=2)
    for r in repos:
        typer.echo(f"{r.name} @ {r.commit[:10]} as of {r.as_of}")
        path = run_repo(r, workdir, outdir, epss_dir)
        typer.echo(f"  wrote {path}")


if __name__ == "__main__":
    app()
