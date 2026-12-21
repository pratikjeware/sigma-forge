"""``forge attack ...``, ``forge extract`` and ``forge bench extraction``.

Typical flow::

    forge attack download                  # fetch the pinned ATT&CK STIX bundle
    forge attack index                     # embed every active technique (Ollama)
    forge extract https://example.org/report.html
    forge bench extraction --model qwen2.5:7b-instruct
"""

import json
import re
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Final

import httpx
import typer
from pydantic import ValidationError

from forge.attack.catalog import AttackCatalog
from forge.attack.download import ENTERPRISE_19_2, ensure_bundle
from forge.bench.extraction import (
    BenchConfig,
    BenchResult,
    ReportScore,
    bench_result,
    score_reports,
)
from forge.bench.gold import GoldReport, fetch_snapshot, load_gold
from forge.cli_support import EXIT_CHECK_FAILED, fail, load_cli_settings
from forge.config import Settings
from forge.errors import ForgeError
from forge.extract.extractor import ExtractionResult, ExtractorConfig, TTPExtractor
from forge.ingest.chunk import chunk_text
from forge.ingest.convert import ReportText, detect_format, to_text
from forge.ingest.load import IngestLimits, load_report
from forge.ingest.sections import behaviour_text
from forge.llm.cache import FileResponseCache
from forge.llm.client import GenerationOptions, OllamaClient
from forge.rag.attack_index import (
    AttackRetriever,
    EmbeddingConfig,
    attack_index_meta,
    build_attack_index,
)
from forge.rag.vector_index import VectorIndex

MAX_BUNDLE_BYTES: Final = 256 * 1024 * 1024
DEFAULT_RESULTS_DIR: Final = Path("bench/results")

attack_app = typer.Typer(help="Download and index MITRE ATT&CK Enterprise.")
bench_app = typer.Typer(help="Evaluate pipeline stages against gold sets.")

ModelOption = Annotated[
    str | None, typer.Option("--model", help="Chat model tag; defaults to FORGE_EXTRACT_MODEL.")
]


@dataclass(frozen=True)
class ExtractionPipeline:
    """The ATT&CK catalogue and the TTP extractor of one command."""

    catalog: AttackCatalog
    extractor: TTPExtractor


def _embedding(settings: Settings) -> EmbeddingConfig:
    return EmbeddingConfig(
        model=settings.embed_model,
        document_prefix=settings.embed_document_prefix,
        query_prefix=settings.embed_query_prefix,
    )


def _llm_http(settings: Settings) -> httpx.Client:
    return httpx.Client(base_url=str(settings.ollama_url), timeout=settings.llm_timeout_s)


def _web_http(settings: Settings) -> httpx.Client:
    return httpx.Client(
        timeout=settings.ingest_timeout_s,
        follow_redirects=True,
        max_redirects=5,
        headers={"User-Agent": "sigma-forge (threat report ingestion)"},
    )


def _catalog(settings: Settings) -> AttackCatalog:
    return AttackCatalog.from_bundle(settings.attack_bundle, max_bytes=MAX_BUNDLE_BYTES)


@contextmanager
def extraction_pipeline(
    settings: Settings, model: str, *, cache_only: bool = False
) -> Iterator[ExtractionPipeline]:
    """Open the ATT&CK catalogue and index and an extractor for ``model``."""
    catalog = _catalog(settings)
    embedding = _embedding(settings)
    index = VectorIndex.load(settings.attack_index, attack_index_meta(catalog, embedding))
    with _llm_http(settings) as http:
        client = OllamaClient(
            http,
            cache=FileResponseCache(settings.cache_dir),
            max_response_bytes=settings.llm_max_response_bytes,
            cache_only=cache_only,
        )
        config = ExtractorConfig(
            model=model,
            candidates_k=settings.candidates_k,
            min_confidence=settings.min_confidence,
            options=GenerationOptions(
                temperature=settings.temperature,
                seed=settings.seed,
                num_ctx=settings.extract_num_ctx,
                think=settings.think,
            ),
        )
        retriever = AttackRetriever(catalog, index, client, embedding)
        yield ExtractionPipeline(catalog, TTPExtractor(client, retriever, catalog, config))


@attack_app.command("download")
def attack_download() -> None:
    """Download the pinned ATT&CK Enterprise STIX bundle and verify its SHA-256.

    The file goes to FORGE_ATTACK_BUNDLE; an existing file with the right checksum is
    kept.

    Example: forge attack download
    """
    settings = load_cli_settings()
    try:
        with _web_http(settings) as http:
            fetched = ensure_bundle(ENTERPRISE_19_2, settings.attack_bundle, http)
        catalog = _catalog(settings)
    except ForgeError as exc:
        raise fail(exc) from exc
    state = "downloaded" if fetched else "present"
    typer.echo(
        f"[ok] ATT&CK {catalog.version} {state} at {settings.attack_bundle}: "
        f"{len(catalog.active())} active techniques, {len(catalog.tactics)} tactics"
    )


@attack_app.command("index")
def attack_index() -> None:
    """Embed every active ATT&CK technique with FORGE_EMBED_MODEL and save the index.

    Needs the bundle (`forge attack download`) and a running Ollama server. Takes
    about 20 seconds with nomic-embed-text on an Apple M-series laptop.

    Example: forge attack index
    """
    settings = load_cli_settings()
    try:
        catalog = _catalog(settings)
        with _llm_http(settings) as http:
            client = OllamaClient(http, max_response_bytes=settings.llm_max_response_bytes)
            index = build_attack_index(catalog, client, _embedding(settings))
        index.save(settings.attack_index)
    except ForgeError as exc:
        raise fail(exc) from exc
    typer.echo(f"[ok] indexed {len(index.ids)} techniques into {settings.attack_index}")


def extract(
    source: Annotated[str, typer.Argument(help="Report URL (http/https) or local file path.")],
    model: ModelOption = None,
    as_json: Annotated[
        bool, typer.Option("--json", help="Print the TTPs as JSON instead of a table.")
    ] = False,
) -> None:
    """Extract validated ATT&CK TTPs from a threat report (HTML, PDF, Markdown or text).

    Indicator listings, defender guidance (detection, mitigations) and boilerplate
    sections are skipped. For each remaining chunk the model lists the attacker's
    behaviours, then each behaviour is mapped to its retrieved ATT&CK candidates in a
    call of its own.

    Examples:
        forge extract https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-050a
        forge extract report.pdf --model llama3.1:8b --json
    """
    settings = load_cli_settings()
    try:
        result = extract_report(settings, source, model or settings.extract_model)
    except ForgeError as exc:
        raise fail(exc) from exc
    _print_extraction(result, as_json=as_json)


def extract_report(settings: Settings, source: str, model: str) -> ExtractionResult:
    """Fetch or read a report, chunk its behaviour sections and extract its TTPs.

    Raises:
        ForgeError: If the report cannot be loaded or the model cannot be reached.
    """
    limits = IngestLimits(settings.ingest_max_bytes, settings.ingest_max_pdf_pages)
    with _web_http(settings) as web:
        report = load_report(source, limits, web)
    chunks = chunk_text(
        behaviour_text(report.text),
        max_tokens=settings.chunk_tokens,
        overlap_tokens=settings.chunk_overlap_tokens,
    )
    with extraction_pipeline(settings, model) as pipeline:
        return pipeline.extractor.extract(chunks)


def _print_extraction(result: ExtractionResult, *, as_json: bool) -> None:
    if as_json:
        payload = [
            {**e.ttp.model_dump(), "chunks": list(e.chunks), "replaced_ids": list(e.replaced_ids)}
            for e in result.ttps
        ]
        typer.echo(json.dumps(payload, indent=2, ensure_ascii=False))
        return
    for e in result.ttps:
        typer.echo(
            f"{e.ttp.technique_id:<10} {e.ttp.tactic:<20} {e.ttp.technique_name}  "
            f"(confidence {e.ttp.confidence:.2f}, chunks {list(e.chunks)})"
        )
    typer.echo(
        f"{len(result.ttps)} TTPs from {result.behaviours} behaviours in {result.chunks} chunks; "
        f"{len(result.rejected)} rejected by validation "
        f"({result.failed_calls} unusable model answers)"
    )


@bench_app.command("extraction")
def bench_extraction(
    model: ModelOption = None,
    only: Annotated[
        list[str] | None, typer.Option("--only", help="Evaluate only this report id (repeatable).")
    ] = None,
    split: Annotated[
        str | None, typer.Option(help="Evaluate only the 'dev' or 'test' split.")
    ] = None,
    out: Annotated[
        Path | None,
        typer.Option(help="Result file; defaults to bench/results/m2-extraction-<model>.json."),
    ] = None,
    cached: Annotated[
        bool,
        typer.Option(
            "--cached",
            help="Answer only from the LLM cache and check the result equals the --out "
            "file instead of writing it.",
        ),
    ] = False,
) -> None:
    """Score TTP extraction against the gold set (technique and exact-ID P/R/F1).

    The gold set is FORGE_GOLD_TTPS. Report snapshots are fetched once from the
    Internet Archive and verified by SHA-256; model answers are cached, so a re-run
    with the same settings reproduces the result without calling the model. With
    --cached a cache miss is an error and the result is compared with the committed
    file (exit 1 if they differ).

    Examples:
        forge bench extraction --model qwen2.5:7b-instruct
        forge bench extraction --split dev --only aa25-050a
        forge bench extraction --model qwen2.5:7b-instruct --cached
    """
    settings = load_cli_settings()
    tag = model or settings.extract_model
    try:
        reports = load_gold(settings.gold_ttps).select(only or (), split)
        with (
            _web_http(settings) as web,
            extraction_pipeline(settings, tag, cache_only=cached) as pipeline,
        ):
            config = _bench_config(settings, tag)
            scores = []
            for score in score_reports(
                reports,
                lambda r: _gold_text(r, settings, web),
                pipeline.extractor.extract,
                pipeline.catalog,
                config,
            ):
                _print_report(score)
                scores.append(score)
            result = bench_result(scores, pipeline.catalog.version, config)
    except ForgeError as exc:
        raise fail(exc) from exc
    target = out or DEFAULT_RESULTS_DIR / f"m2-extraction-{_slug(tag)}.json"
    _print_summary(result)
    if cached:
        _check_reproduced(result, target)
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
    typer.echo(f"results written to {target}")


def _check_reproduced(result: BenchResult, target: Path) -> None:
    """Exit 1 unless ``result`` equals the committed result file ``target``."""
    try:
        committed = BenchResult.model_validate_json(target.read_bytes())
    except (OSError, ValidationError) as exc:
        typer.echo(f"Cannot read the committed result {target}: {exc}", err=True)
        raise typer.Exit(EXIT_CHECK_FAILED) from exc
    if committed != result:
        typer.echo(f"[--] the cached run does not reproduce {target}", err=True)
        raise typer.Exit(EXIT_CHECK_FAILED)
    typer.echo(f"[ok] reproduced {target}")


def _gold_text(report: GoldReport, settings: Settings, web: httpx.Client) -> ReportText:
    data = fetch_snapshot(
        report, settings.reports_cache_dir, web, max_bytes=settings.ingest_max_bytes
    )
    fmt = detect_format(data, name=report.url)
    return to_text(data, fmt, source=report.url, max_pdf_pages=settings.ingest_max_pdf_pages)


def _bench_config(settings: Settings, model: str) -> BenchConfig:
    return BenchConfig(
        model=model,
        embed_model=settings.embed_model,
        candidates_k=settings.candidates_k,
        min_confidence=settings.min_confidence,
        chunk_tokens=settings.chunk_tokens,
        chunk_overlap_tokens=settings.chunk_overlap_tokens,
        temperature=settings.temperature,
        seed=settings.seed,
        num_ctx=settings.extract_num_ctx,
        think=settings.think,
    )


def _slug(tag: str) -> str:
    """File-name-safe model tag, e.g. ``qwen2.5-7b-instruct``."""
    return re.sub(r"[^a-z0-9.]+", "-", tag.lower()).strip("-")


def _print_report(score: ReportScore) -> None:
    t = score.technique
    typer.echo(
        f"{score.id:<10} {score.split:<4} chunks={score.chunks:<3} "
        f"P={t.precision:.2f} R={t.recall:.2f} F1={t.f1:.2f} "
        f"(gold {len(score.gold)}, predicted {len(score.predicted)})"
    )


def _print_summary(result: BenchResult) -> None:
    for name, summary in [("all", result.overall), *sorted(result.by_split.items())]:
        t, e = summary.technique_micro, summary.exact_micro
        typer.echo(
            f"{name:<5} reports={summary.reports:<3} technique P={t.precision:.3f} "
            f"R={t.recall:.3f} F1={t.f1:.3f} (macro {summary.technique_macro_f1:.3f}) | "
            f"exact F1={e.f1:.3f} (macro {summary.exact_macro_f1:.3f})"
        )
