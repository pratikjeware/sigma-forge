"""Sigma-Bench commands (M6): ``forge bench ablation|report`` and ``forge bench --cached``.

Typical flow on the maintainer's machine (each cell is one M4 detection run)::

    forge bench ablation                      # every model x context variant
    forge bench ablation --model llama3.1:8b --variant no-rag
    forge bench report                        # summary, table, charts, README block
    forge bench --cached                      # reproduce all of it from the LLM cache
"""

import dataclasses
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, Final

import typer
from pydantic import BaseModel, ValidationError

from forge.bench.ablation import (
    Cell,
    CellConfig,
    CellResult,
    cell_file_name,
    cell_outcome,
    cell_result,
    load_experiments,
)
from forge.bench.charts import render_charts
from forge.bench.detection import ReferenceResult
from forge.bench.extraction import BenchResult as ExtractionResult
from forge.bench.generation import GenerationTask, load_tasks
from forge.bench.prompt_suite import (
    PromptSuiteBaseline,
    changed_prompts,
    describe_models,
    prompt_fingerprint,
    record_run,
)
from forge.bench.report import build_summary, render_table, replace_block
from forge.cli_detection import DetectionRun, reproduces, write_result
from forge.cli_generate import GenerationContext, generation_context, generator_config, model_slug
from forge.cli_support import EXIT_CHECK_FAILED, EXIT_USAGE, fail, load_cli_settings
from forge.config import Settings
from forge.datasets.manifest import Manifest, load_manifest
from forge.errors import ForgeError
from forge.execute.loader import EventStore
from forge.ingest.load import read_bounded_file
from forge.runs import RunStore
from forge.score import SplitScorers

MAX_RESULT_BYTES: Final = 64 * 1024 * 1024
SUMMARY_FILE: Final = "m6-summary.json"
TABLE_FILE: Final = "m6-results.md"
DEFAULT_README: Final = Path("README.md")
BASELINE: Final = Path("bench/promptfoo/baseline.json")


class ResultFileError(ForgeError):
    """A committed result file cannot be read or does not match its schema."""


def _read[T: BaseModel](path: Path, kind: type[T]) -> T:
    try:
        return kind.model_validate_json(read_bounded_file(path, MAX_RESULT_BYTES))
    except (ForgeError, ValidationError) as exc:
        msg = f"Cannot read the result file {path}: {exc}"
        raise ResultFileError(msg) from exc


def _cell_config(settings: Settings, cell: Cell, context: GenerationContext) -> CellConfig:
    return CellConfig(
        model=cell.model,
        variant=cell.variant,
        embed_model=settings.embed_model,
        attack_version=context.catalog.version,
        sigma_corpus_sha256=context.index.meta.documents_sha256,
        max_repairs=settings.max_repairs,
        max_dynamic_repairs=settings.max_dynamic_repairs,
        min_recall=settings.min_recall,
        max_false_positives=settings.max_false_positives,
        temperature=settings.temperature,
        seed=settings.seed,
        num_ctx=settings.generate_num_ctx,
        think=settings.think,
    )


@dataclasses.dataclass(frozen=True)
class _Ablation:
    """What every cell of one ``forge bench ablation`` invocation shares."""

    settings: Settings
    context: GenerationContext
    manifest: Manifest
    splits: SplitScorers
    runs: RunStore

    def run_cell(self, cell: Cell, tasks: Sequence[GenerationTask]) -> CellResult:
        """Run the detection benchmark over ``tasks`` with the cell's model and variant."""
        generator = dataclasses.replace(
            generator_config(self.settings, cell.model),
            examples_k=cell.variant.examples_k,
            show_fields=cell.variant.show_fields,
        )
        config = _cell_config(self.settings, cell, self.context)
        run = DetectionRun(self.settings, self.context, self.manifest, self.splits, generator)
        run_id = self.runs.start("bench ablation", config.model_dump())
        outcomes = []
        for task in tasks:
            result, stages = run(task)
            self.runs.record(run_id, task.id, result, stages)
            outcomes.append(cell_outcome(task.id, result, stages))
            o = outcomes[-1].detection
            typer.echo(
                f"{'[ok]' if o.passed else '[--]'} {cell.model} {cell.variant.id} "
                f"{o.id[:48]:<48} held-out F1 {o.f1['single_shot']:.2f} / "
                f"{o.f1['static']:.2f} / {o.f1['final']:.2f}"
            )
        return cell_result(config, outcomes)


def _ablation(
    settings: Settings, cells: Sequence[Cell], only: Sequence[str], out_dir: Path, *, cached: bool
) -> bool:
    """Run (or, with ``cached``, reproduce) each cell; whether every cached one matched."""
    tasks = load_tasks(settings.generation_tasks).select(only)
    manifest = load_manifest(settings.datasets_manifest)
    store = EventStore.open(settings.events_db)
    runs = RunStore.open(settings.runs_db)
    reproduced = True
    try:
        with generation_context(settings, cache_only=cached) as context:
            bench = _Ablation(settings, context, manifest, SplitScorers(store), runs)
            for cell in cells:
                record = bench.run_cell(cell, tasks)
                s = record.summary
                typer.echo(
                    f"{cell.model} {cell.variant.id}: static pass "
                    f"{s.static_pass_rate['final']:.3f}, "
                    f"field hallucination {s.field_hallucination_rate:.3f}, held-out mean F1 "
                    f"{s.detection.mean_f1['final']:.3f}"
                )
                target = out_dir / cell_file_name(model_slug(cell.model), cell.variant.id)
                if cached:
                    reproduced = reproduces(record, target, CellResult) and reproduced
                else:
                    write_result(record, target)
    finally:
        runs.close()
        store.close()
    return reproduced


def bench_ablation(
    model: Annotated[
        list[str] | None, typer.Option("--model", help="Only this model (repeatable).")
    ] = None,
    variant: Annotated[
        list[str] | None, typer.Option("--variant", help="Only this variant id (repeatable).")
    ] = None,
    only: Annotated[
        list[str] | None, typer.Option("--only", help="Only this task id (repeatable).")
    ] = None,
    out_dir: Annotated[
        Path | None,
        typer.Option(help="Where cell results go; defaults to FORGE_RESULTS_DIR."),
    ] = None,
    cached: Annotated[
        bool,
        typer.Option(
            "--cached",
            help="Answer only from the LLM cache and check each cell equals its committed "
            "file instead of writing it.",
        ),
    ] = False,
) -> None:
    """Run the M6 ablation grid: every model x context variant of FORGE_EXPERIMENTS.

    Each cell is one detection benchmark run (as `forge bench detection`) over every
    generation task, with the variant's SigmaHQ examples and field list, and records
    held-out F1 for single-shot, static repair and static + dynamic repair, the static
    pass rate, field hallucination, calls, tokens and generation time. Results go to
    m6-<model>-<variant>.json. Use --out-dir with --only, so partial runs do not
    replace committed results. Exits 1 if a --cached cell does not reproduce.

    Examples:
        forge bench ablation
        forge bench ablation --model llama3.1:8b --variant no-rag
        forge bench ablation --only t1033_whoami_priv_whoami_priv_sysmon --out-dir /tmp/m6
        forge bench ablation --cached
    """
    settings = load_cli_settings()
    try:
        cells = load_experiments(settings.experiments).cells(model or (), variant or ())
        ok = _ablation(settings, cells, only or [], out_dir or settings.results_dir, cached=cached)
    except ForgeError as exc:
        raise fail(exc) from exc
    if not ok:
        raise typer.Exit(EXIT_CHECK_FAILED)


def _report_files(settings: Settings, readme: Path) -> dict[Path, str]:
    """Every file ``forge bench report`` writes, with its content."""
    experiments = load_experiments(settings.experiments)
    results_dir = settings.results_dir
    results = {}
    for cell in experiments.cells():
        path = results_dir / cell_file_name(model_slug(cell.model), cell.variant.id)
        if path.is_file():
            results[(cell.model, cell.variant.id)] = _read(path, CellResult)
    extraction = {
        m: _read(path, ExtractionResult)
        for m in experiments.models
        if (path := results_dir / f"m2-extraction-{model_slug(m)}.json").is_file()
    }
    reference_path = results_dir / "m4-reference.json"
    reference = _read(reference_path, ReferenceResult).summary if reference_path.is_file() else None
    summary = build_summary(experiments, results, extraction, reference)
    table = render_table(summary)
    files = {
        results_dir / SUMMARY_FILE: summary.model_dump_json(indent=2) + "\n",
        results_dir / TABLE_FILE: table,
        readme: replace_block(read_bounded_file(readme, MAX_RESULT_BYTES).decode(), table),
    }
    files.update({results_dir / name: svg for name, svg in render_charts(summary).items()})
    return files


def _report(settings: Settings, readme: Path, *, check: bool) -> bool:
    """Write (or, with ``check``, compare) the summary, table, charts and README block."""
    files = _report_files(settings, readme)
    stale = []
    for path, content in files.items():
        if check:
            current = path.read_text(encoding="utf-8") if path.is_file() else None
            if current != content:
                stale.append(path)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
    for path in stale:
        typer.echo(f"[--] {path} does not match the results; run `forge bench report`", err=True)
    if check and not stale:
        typer.echo(f"[ok] the summary, table, charts and {readme} match the results")
    if not check:
        typer.echo(f"wrote {', '.join(str(p) for p in files)}")
    return not stale


def bench_report(
    readme: Annotated[
        Path, typer.Option(help="README whose Sigma-Bench block gets the table.")
    ] = DEFAULT_README,
    check: Annotated[
        bool,
        typer.Option("--check", help="Compare with the committed files instead of writing."),
    ] = False,
) -> None:
    """Summarise every ablation cell into a table, charts and the README results block.

    Reads m6-<model>-<variant>.json for each cell of FORGE_EXPERIMENTS (all must exist,
    from the same tasks and with the file's variants), plus the M2 extraction and M4
    reference results when present, and writes m6-summary.json, m6-results.md, two SVG
    charts and the block between the sigma-bench markers of the README. With --check,
    exits 1 if any of them is out of date.

    Examples:
        forge bench report
        forge bench report --check
    """
    settings = load_cli_settings()
    try:
        ok = _report(settings, readme, check=check)
    except ForgeError as exc:
        raise fail(exc) from exc
    if not ok:
        raise typer.Exit(EXIT_CHECK_FAILED)


def bench_main(
    ctx: typer.Context,
    cached: Annotated[
        bool,
        typer.Option(
            "--cached",
            help="Reproduce every Sigma-Bench cell from the LLM cache and check the "
            "summary, charts and README table.",
        ),
    ] = False,
) -> None:
    """Evaluate pipeline stages against gold sets, and run Sigma-Bench (M6).

    `forge bench --cached` reruns every ablation cell from cached model answers only,
    compares each with its committed result, then checks the summary, charts and the
    README table (exit 1 on any difference).
    """
    if ctx.invoked_subcommand is not None:
        if cached:
            typer.echo("error: put --cached after the subcommand", err=True)
            raise typer.Exit(EXIT_USAGE)
        return
    if not cached:
        typer.echo(ctx.get_help())
        return
    settings = load_cli_settings()
    try:
        cells = load_experiments(settings.experiments).cells()
        ok = _ablation(settings, cells, [], settings.results_dir, cached=True)
        ok = _report(settings, DEFAULT_README, check=True) and ok
    except ForgeError as exc:
        raise fail(exc) from exc
    if not ok:
        raise typer.Exit(EXIT_CHECK_FAILED)


def bench_prompts(
    record: Annotated[
        Path | None,
        typer.Option(help="promptfoo output file of a run to record as the new baseline."),
    ] = None,
    check: Annotated[
        bool,
        typer.Option("--check", help="Exit 1 if a prompt changed since the recorded run."),
    ] = False,
) -> None:
    """Record a prompt-suite run as the baseline, or check the prompts have not changed since.

    scripts/prompt_suite.sh runs the promptfoo suite (bench/promptfoo) against local
    models (one per stage, named in the suite) and then calls `forge bench prompts
    --record <output>`. That refuses the run if a case that passed in the committed
    baseline now fails; otherwise it writes bench/promptfoo/baseline.json with the
    model of each stage, the passing cases, the known failures with their reasons and
    a SHA-256 of every prompt file and of the suite. CI runs `forge bench prompts
    --check`, so a prompt change cannot be merged without a new recorded run.

    Examples:
        forge bench prompts --check
        forge bench prompts --record .forge-cache/promptfoo/results.json
    """
    if (record is None) == (not check):
        typer.echo("error: give exactly one of --record and --check", err=True)
        raise typer.Exit(EXIT_USAGE)
    try:
        if record is not None:
            previous = _read(BASELINE, PromptSuiteBaseline) if BASELINE.exists() else None
            entry = record_run(read_bounded_file(record, MAX_RESULT_BYTES), previous)
            write_result(entry, BASELINE)
            _print_baseline(entry)
            return
        recorded = _read(BASELINE, PromptSuiteBaseline)
        changed = changed_prompts(recorded, prompt_fingerprint())
    except ForgeError as exc:
        raise fail(exc) from exc
    if changed:
        typer.echo(
            f"[--] changed since the recorded prompt-suite run: {', '.join(changed)}; "
            "run scripts/prompt_suite.sh and commit bench/promptfoo/baseline.json",
            err=True,
        )
        raise typer.Exit(EXIT_CHECK_FAILED)
    typer.echo(
        f"[ok] prompts unchanged since the recorded run with {describe_models(recorded)} "
        f"({len(recorded.passed)} passing, {len(recorded.known_failures)} known failures)"
    )


def _print_baseline(baseline: PromptSuiteBaseline) -> None:
    typer.echo(
        f"[ok] baseline recorded with {describe_models(baseline)}: "
        f"{len(baseline.passed)} passing, {len(baseline.known_failures)} known failures"
    )
    for name, reason in baseline.known_failures.items():
        typer.echo(f"[--] {name}: {reason}")
