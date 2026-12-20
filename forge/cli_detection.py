"""Dynamic testing commands (M4): ``forge score``, ``forge bench detection|reference``.

Typical flow::

    forge datasets load                              # event store (M1)
    forge bench reference                            # SigmaHQ baseline, no model needed
    forge bench detection --model qwen2.5:7b-instruct
    forge score my_rule.yml --dataset t1033_whoami_priv_whoami_priv_sysmon --split held-out
"""

import datetime
import hashlib
from pathlib import Path
from typing import Annotated, Final

import typer
from pydantic import BaseModel, ValidationError

from forge.bench.detection import (
    STAGES,
    DetectionBenchConfig,
    DetectionBenchResult,
    DetectionOutcome,
    ReferenceOutcome,
    ReferenceResult,
    Stage,
    detection_outcome,
    reference_record,
    stage_rules,
    summarise_detection,
)
from forge.bench.generation import GenerationTask, load_tasks, task_stamp, task_ttp
from forge.cli_datasets import read_rule
from forge.cli_generate import (
    DEFAULT_RESULTS_DIR,
    GenerationContext,
    ModelOption,
    TaskSetupError,
    generation_context,
    generator_config,
    model_slug,
)
from forge.cli_support import EXIT_CHECK_FAILED, fail, load_cli_settings
from forge.config import Settings
from forge.datasets.manifest import Manifest, load_manifest
from forge.errors import ForgeError
from forge.execute.loader import EventStore
from forge.execute.split import Split
from forge.generate.generator import GenerationResult, GeneratorConfig
from forge.runs import RunStore
from forge.score import RuleTest, Score, SplitScorers

REFERENCE_RESULT: Final = DEFAULT_RESULTS_DIR / "m4-reference.json"


def _no_fields(_field: str) -> bool:
    """Sample filter for commands that print counts only."""
    return False


def _print_score(label: str, test: RuleTest) -> None:
    if test.score is None:
        typer.echo(f"{label}: cannot run: {test.error}")
        return
    s = test.score
    typer.echo(
        f"{label}: TP {s.tp}/{s.malicious}, FP {s.fp}/{s.benign}, precision "
        f"{_fmt(s.precision)}, recall {_fmt(s.recall)}, F1 {_fmt(s.f1)}, "
        f"noise/10k {_fmt(s.noise_per_10k)}{', zero-hit' if s.zero_hit else ''}"
    )


def _fmt(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def score(
    rule: Annotated[Path, typer.Argument(help="Sigma rule file (YAML).")],
    dataset: Annotated[str, typer.Option(help="Dataset id whose labels the rule is scored on.")],
    split: Annotated[
        list[Split] | None,
        typer.Option(help="Split(s) to score on; default both, dev first."),
    ] = None,
) -> None:
    """Score a Sigma rule on the dev and held-out splits of a labelled dataset.

    Prints TP, FP (the dataset's benign events plus the benign events of every other
    dataset in the table), precision, recall, F1, noise per 10,000 benign events and the
    zero-hit flag. Needs `forge datasets load`. Exits 1 if the rule cannot run.

    Examples:
        forge score rule.yml --dataset t1033_whoami_priv_whoami_priv_sysmon
        forge score rule.yml --dataset t1033_whoami_priv_whoami_priv_sysmon --split held-out
    """
    settings = load_cli_settings()
    try:
        text = read_rule(rule)
        store = EventStore.open(settings.events_db)
        try:
            splits = SplitScorers(store)
            tests = [
                (which, splits.scorer(dataset, which, _no_fields).test(text))
                for which in split or list(Split)
            ]
        finally:
            store.close()
    except ForgeError as exc:
        raise fail(exc) from exc
    for which, test in tests:
        _print_score(str(which), test)
    if any(test.score is None for _, test in tests):
        raise typer.Exit(EXIT_CHECK_FAILED)


def reproduces[T: BaseModel](result: T, target: Path, kind: type[T]) -> bool:
    """Whether ``result`` equals the committed result file ``target`` (printing the verdict)."""
    try:
        committed = kind.model_validate_json(target.read_bytes())
    except (OSError, ValidationError) as exc:
        typer.echo(f"Cannot read the committed result {target}: {exc}", err=True)
        return False
    if committed != result:
        typer.echo(f"[--] this run does not reproduce {target}", err=True)
        return False
    typer.echo(f"[ok] reproduced {target}")
    return True


def _check_reproduced[T: BaseModel](result: T, target: Path, kind: type[T]) -> None:
    """Exit 1 unless ``result`` equals the committed result file ``target``."""
    if not reproduces(result, target, kind):
        raise typer.Exit(EXIT_CHECK_FAILED)


def write_result(result: BaseModel, target: Path) -> None:
    """Write a result record as indented JSON."""
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
    typer.echo(f"results written to {target}")


def bench_reference(
    out: Annotated[Path, typer.Option(help="Result file.")] = REFERENCE_RESULT,
    check: Annotated[
        bool,
        typer.Option("--check", help="Compare with the --out file instead of writing it."),
    ] = False,
) -> None:
    """Score each dataset's SigmaHQ reference rule on the dev and held-out splits.

    The baseline for generated rules, with the same split and scorer, and no model.
    Needs `forge datasets load` and the pinned SigmaHQ checkout (FORGE_SIGMA_RULES_DIR).
    With --check, exits 1 unless the result equals the committed file.

    Examples:
        forge bench reference
        forge bench reference --check
    """
    settings = load_cli_settings()
    try:
        manifest = load_manifest(settings.datasets_manifest)
        store = EventStore.open(settings.events_db)
        try:
            splits = SplitScorers(store)
            outcomes = [
                _reference(settings, splits, entry.id, entry.reference_rule)
                for entry in manifest.datasets
                if entry.reference_rule is not None
            ]
        finally:
            store.close()
    except ForgeError as exc:
        raise fail(exc) from exc
    record = reference_record(outcomes)
    s = record.summary
    typer.echo(
        f"{s.rules} reference rules: held-out median F1 {s.median_f1:.3f}, mean "
        f"{s.mean_f1:.3f}, zero-hit rate {s.zero_hit_rate:.3f}, mean noise/10k "
        f"{s.mean_noise_per_10k:.2f}"
    )
    if check:
        _check_reproduced(record, out, ReferenceResult)
        return
    write_result(record, out)


def _reference(
    settings: Settings, splits: SplitScorers, dataset_id: str, path: str
) -> ReferenceOutcome:
    text = read_rule(settings.sigma_rules_dir / path)
    dev = splits.scorer(dataset_id, Split.DEV, _no_fields).test(text)
    held = splits.scorer(dataset_id, Split.HELD_OUT, _no_fields).test(text)
    return ReferenceOutcome(
        id=dataset_id,
        reference_rule=path,
        rule_sha256=hashlib.sha256(text.encode()).hexdigest(),
        dev=dev.score,
        held_out=held.score,
        error=dev.error or held.error,
    )


def _detection_config(
    settings: Settings, model: str, context: GenerationContext
) -> DetectionBenchConfig:
    return DetectionBenchConfig(
        model=model,
        embed_model=settings.embed_model,
        attack_version=context.catalog.version,
        sigma_corpus_sha256=context.index.meta.documents_sha256,
        examples_k=settings.examples_k,
        max_repairs=settings.max_repairs,
        max_dynamic_repairs=settings.max_dynamic_repairs,
        min_recall=settings.min_recall,
        max_false_positives=settings.max_false_positives,
        temperature=settings.temperature,
        seed=settings.seed,
        num_ctx=settings.generate_num_ctx,
        think=settings.think,
    )


class DetectionRun:
    """Runs one task: generate against dev, then score each stage on held-out.

    Shared by ``forge bench detection`` (M4) and ``forge bench ablation`` (M6), which
    passes its own generator settings for each experiment.
    """

    def __init__(
        self,
        settings: Settings,
        context: GenerationContext,
        manifest: Manifest,
        splits: SplitScorers,
        config: GeneratorConfig,
    ) -> None:
        """Bind a run to its settings, context, datasets and generator settings."""
        self._today = datetime.date.today()
        self._settings = settings
        self._context = context
        self._manifest = manifest
        self._splits = splits
        self._config = config

    def __call__(self, task: GenerationTask) -> tuple[GenerationResult, dict[Stage, Score | None]]:
        """Generate the task's rule with dev-split repair and score each stage on held-out.

        Raises:
            TaskSetupError: If the task's log source has no field dictionary.
        """
        dictionary = self._context.dictionaries.for_logsource(task.logsource.as_sigma())
        if dictionary is None:
            msg = f"Task {task.id}: no field dictionary for {task.logsource.label}"
            raise TaskSetupError(msg)
        reference = self._manifest.get(task.id).reference_rule
        exclude = [self._context.corpus.id_of_path(reference)] if reference else []
        stamp = task_stamp(task.id, self._settings.rule_author, self._today)
        generator = self._context.generator(self._settings, self._config.model, stamp, self._config)
        dev = self._splits.scorer(task.id, Split.DEV, dictionary.allows)
        result = generator.generate(
            task_ttp(task, self._context.catalog), dictionary, [i for i in exclude if i], dev
        )
        # The held-out scorer exists only after the loop has finished.
        held_out = self._splits.scorer(task.id, Split.HELD_OUT, dictionary.allows)
        scores: dict[str, Score | None] = {}
        stages: dict[Stage, Score | None] = {}
        for stage, rule in stage_rules(result).items():
            if rule is not None and rule not in scores:
                scores[rule] = held_out.test(rule).score
            stages[stage] = scores[rule] if rule is not None else None
        return result, stages


def bench_detection(
    model: ModelOption = None,
    only: Annotated[
        list[str] | None, typer.Option("--only", help="Run only this task id (repeatable).")
    ] = None,
    out: Annotated[
        Path | None,
        typer.Option(help="Result file; defaults to bench/results/m4-detection-<model>.json."),
    ] = None,
    rules_out: Annotated[
        Path | None, typer.Option(help="Also write each final rule to this directory.")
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
    """Generate with dynamic repair on dev data and score on held-out data (M4).

    For each task (FORGE_GENERATION_TASKS) the rule is generated and statically
    repaired as in `forge bench generation`, then tested on the dev half of its dataset
    and repaired while dev recall is below FORGE_MIN_RECALL or it matches more than
    FORGE_MAX_FALSE_POSITIVES benign events (FORGE_MAX_DYNAMIC_REPAIRS rounds). The
    single-shot, static and final rules are then scored on the held-out half, which the
    loop never sees. Every attempt is recorded in FORGE_RUNS_DB. Prints the median
    held-out F1 per stage and whether repair improves on single-shot (M4 acceptance).

    Examples:
        forge bench detection --model qwen2.5:7b-instruct
        forge bench detection --only t1033_whoami_priv_whoami_priv_sysmon
        forge bench detection --model qwen2.5:7b-instruct --cached
    """
    settings = load_cli_settings()
    tag = model or settings.model
    try:
        record = _run_detection(settings, tag, only or [], rules_out, cached=cached)
    except ForgeError as exc:
        raise fail(exc) from exc
    target = out or DEFAULT_RESULTS_DIR / f"m4-detection-{model_slug(tag)}.json"
    _print_detection_summary(record)
    if cached:
        _check_reproduced(record, target, DetectionBenchResult)
        return
    write_result(record, target)


def _run_detection(
    settings: Settings, tag: str, only: list[str], rules_out: Path | None, *, cached: bool
) -> DetectionBenchResult:
    tasks = load_tasks(settings.generation_tasks).select(only)
    manifest = load_manifest(settings.datasets_manifest)
    store = EventStore.open(settings.events_db)
    runs = RunStore.open(settings.runs_db)
    try:
        with generation_context(settings, cache_only=cached) as context:
            config = _detection_config(settings, tag, context)
            run_id = runs.start("bench detection", config.model_dump())
            run = DetectionRun(
                settings, context, manifest, SplitScorers(store), generator_config(settings, tag)
            )
            outcomes: list[DetectionOutcome] = []
            for task in tasks:
                result, stages = run(task)
                runs.record(run_id, task.id, result, stages)
                outcomes.append(detection_outcome(task.id, result, stages))
                _print_outcome(outcomes[-1])
                if rules_out is not None and result.rule_yaml is not None:
                    rules_out.mkdir(parents=True, exist_ok=True)
                    (rules_out / f"{task.id}.yml").write_text(result.rule_yaml, encoding="utf-8")
    finally:
        runs.close()
        store.close()
    return DetectionBenchResult(
        config=config, summary=summarise_detection(outcomes), tasks=outcomes
    )


def _print_outcome(o: DetectionOutcome) -> None:
    f1 = " ".join(f"{stage}={o.f1[stage]:.2f}" for stage in STAGES)
    typer.echo(
        f"{'[ok]' if o.passed else '[--]'} {o.id[:52]:<52} held-out F1 {f1} "
        f"dynamic repairs={o.dynamic_repairs}"
    )


def _print_detection_summary(result: DetectionBenchResult) -> None:
    s = result.summary
    medians = ", ".join(f"{stage} {s.median_f1[stage]:.3f}" for stage in STAGES)
    typer.echo(
        f"held-out median F1: {medians}; mean gain over single-shot {s.mean_gain:+.3f} "
        f"({s.improved} improved, {s.worsened} worsened, {s.unchanged} unchanged); "
        f"zero-hit rate {s.zero_hit_rate:.3f}; mean noise/10k {s.mean_noise_per_10k:.2f}"
    )
    verdict = "meets" if result.meets_acceptance else "does not meet"
    typer.echo(f"M4 acceptance (repair improves held-out F1 over single-shot): {verdict} it")
