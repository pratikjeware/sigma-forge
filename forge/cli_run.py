"""End-to-end commands (M5): ``forge run`` and ``forge convert``.

Typical flow::

    uv sync --project toolchains/kusto --locked     # once, for KQL (ADR 0020)
    forge convert rule.yml                           # SPL, Lucene, ES|QL and KQL
    forge run https://example.org/report.html --out detections/
    forge run https://example.org/report.html --out ../my-detections --pr
"""

from pathlib import Path
from typing import Annotated, Final

import typer

from forge.cli_datasets import read_rule
from forge.cli_generate import ModelOption
from forge.cli_support import EXIT_CHECK_FAILED, fail, load_cli_settings
from forge.config import Settings
from forge.convert.kusto import KustoSidecar
from forge.convert.targets import Conversion, ConversionStatus, RuleConverter, Target
from forge.errors import ForgeError
from forge.flow import pull_request, run_report
from forge.output.emit import emit
from forge.output.pr import PullRequestPublisher

TargetOption = Annotated[
    list[Target] | None,
    typer.Option("--target", help="Query language (repeatable); default: all four."),
]
DEFAULT_OUT: Final = Path("detections")


def make_converter(settings: Settings, targets: list[Target] | None) -> RuleConverter:
    """A converter for ``targets`` (all by default), locating the KQL sidecar if needed.

    Raises:
        KustoToolchainError: If KQL is requested and the sidecar is not set up.
    """
    chosen = targets or list(Target)
    kusto = KustoSidecar.locate(settings.kusto_toolchain_dir) if Target.KQL in chosen else None
    return RuleConverter(chosen, kusto)


def _print_conversion(c: Conversion) -> None:
    if c.status is not ConversionStatus.OK:
        typer.echo(f"[{c.status.value}] {c.target.label}: {c.message}")
        return
    typer.echo(f"[ok] {c.target.label} (pipeline {c.pipeline or 'none'}; {c.mapping})")
    for query in c.queries:
        typer.echo("\n".join(f"    {line}" for line in query.splitlines()))


def convert(
    rules: Annotated[list[Path], typer.Argument(help="Sigma rule files to convert.")],
    target: TargetOption = None,
) -> None:
    """Convert Sigma rules to Splunk SPL, Elastic Lucene and ES|QL, and Microsoft KQL.

    The pipeline is chosen by each rule's log source (Windows rules get the backend's
    Windows field mapping; other log sources keep their own field names). KQL runs in
    the isolated toolchains/kusto environment; set it up once with
    `uv sync --project toolchains/kusto --locked`. Exits 1 if any conversion failed;
    a target that has no pipeline for the log source is reported as unsupported.

    Examples:
        forge convert rule.yml
        forge convert rules/*.yml --target splunk --target esql
    """
    settings = load_cli_settings()
    try:
        converter = make_converter(settings, target)
        results = [(path, converter.convert(read_rule(path))) for path in rules]
    except ForgeError as exc:
        raise fail(exc) from exc
    for path, conversions in results:
        typer.echo(f"== {path}")
        for c in conversions:
            _print_conversion(c)
    if any(c.status is ConversionStatus.FAILED for _, cs in results for c in cs):
        raise typer.Exit(EXIT_CHECK_FAILED)


def run(
    source: Annotated[str, typer.Argument(help="Report URL (http/https) or local file path.")],
    out: Annotated[
        Path, typer.Option(help="Output directory (rules/, tests/, reports/).")
    ] = DEFAULT_OUT,
    model: ModelOption = None,
    target: TargetOption = None,
    pr: Annotated[
        bool, typer.Option("--pr", help="Commit the output on a new branch and open a PR (gh).")
    ] = False,
) -> None:
    """Report in, tested detections out: extract, generate, score, convert, emit, PR.

    Extracts the report's TTPs with FORGE_EXTRACT_MODEL, generates with --model (default
    FORGE_MODEL) one rule per TTP whose log source maps to a field dictionary (with dynamic
    repair on the dev split when a labelled dataset exists for the technique), scores it
    on the held-out split, converts it, and writes
    rules/<tactic>/<title>.yml, tests/<id>/positive.json and negative.json,
    reports/<id>.md and a run summary with the score table under --out. With --pr the
    files are committed on a new branch of the git repository holding --out, pushed to
    origin and opened with `gh` against the repository's default branch; those checks
    run before any model call. Needs Ollama, `forge attack index`, `forge sigma index`
    and `forge datasets load`. Exits 1 if no rule was emitted.

    Examples:
        forge run https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-136a
        forge run report.pdf --out ../detections --pr --target splunk --target kql
    """
    settings = load_cli_settings()
    tag = model or settings.model
    try:
        converter = make_converter(settings, target)
        publisher = PullRequestPublisher(out) if pr else None
        if publisher is not None:
            publisher.preflight()
        record = run_report(
            settings, source, tag, converter, lambda e: typer.echo(e.message)
        ).record
        if not record.rules:
            typer.echo("error: no rule passed validation; nothing written", err=True)
            raise typer.Exit(EXIT_CHECK_FAILED)
        result = emit(out, record)
        typer.echo(f"{len(record.rules)} rule(s) written to {out}; summary {out / result.summary}")
        if publisher is not None:
            url = publisher.publish(pull_request(result, record))
            typer.echo(f"[ok] pull request: {url}")
    except ForgeError as exc:
        raise fail(exc) from exc
