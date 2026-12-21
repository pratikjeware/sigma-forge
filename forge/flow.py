"""The end-to-end run behind ``forge run`` and ``forge ui``, as observable steps (M5, M7).

:func:`run_report` extracts a report's TTPs and turns each into a rule record with
:class:`~forge.pipeline.DetectionPipeline`, recording every attempt in the run database
(``FORGE_RUNS_DB``). It reports progress to an :data:`Observer` after each step, so the
command line prints a line per step and the web UI shows the same steps live; neither
front end holds pipeline logic of its own. :func:`pull_request` builds the pull request
both front ends open for the emitted files.

Typical use::

    result = run_report(settings, "report.pdf", "qwen2.5-coder:7b", converter, print)
    written = emit(Path("detections"), result.record)
"""

import datetime
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from forge.cli_extract import extract_report
from forge.cli_generate import generation_context
from forge.config import Settings
from forge.convert.targets import RuleConverter
from forge.datasets.manifest import load_manifest
from forge.execute.loader import EventStore
from forge.models import TTP
from forge.output.emit import EmitResult, slug
from forge.output.pr import PullRequest
from forge.output.record import RunRecord
from forge.pipeline import DetectionPipeline, TTPOutcome
from forge.runs import RunStore

RUN_COMMAND = "run"


class Step(StrEnum):
    """Where a run is."""

    EXTRACT = "extract"
    RULE = "rule"


@dataclass(frozen=True, slots=True)
class RunEvent:
    """One finished step.

    Attributes:
        step: Which step finished.
        message: One line saying what happened (plain text; may quote model output).
        outcome: The TTP's outcome, for a :attr:`Step.RULE` event.
    """

    step: Step
    message: str
    outcome: TTPOutcome | None = None


Observer = Callable[[RunEvent], None]


@dataclass(frozen=True, slots=True)
class RunResult:
    """A finished run.

    Attributes:
        run_id: The run's id in the run database.
        record: What the emitter writes.
        outcomes: Each TTP's outcome, with every generation attempt.
    """

    run_id: int
    record: RunRecord
    outcomes: tuple[TTPOutcome, ...]


def outcome_line(outcome: TTPOutcome) -> str:
    """One line for a TTP's outcome, as ``forge run`` prints it."""
    ttp = outcome.ttp
    if outcome.record is None:
        reason = outcome.not_emitted.reason if outcome.not_emitted else "unknown"
        return f"[--] {ttp.technique_id:<10} {reason}"
    r = outcome.record
    f1 = r.held_out.f1 if r.held_out is not None else None
    score = f"held-out F1 {f1:.3f}" if f1 is not None else "not tested"
    return (
        f"[ok] {ttp.technique_id:<10} {r.logsource:<26} {score}; "
        f"{r.converted}/{len(r.conversions)} conversions"
    )


def _generate(
    settings: Settings,
    model: str,
    ttps: list[TTP],
    converter: RuleConverter,
    observer: Observer,
) -> tuple[int, list[TTPOutcome]]:
    manifest = load_manifest(settings.datasets_manifest)
    store = EventStore.open(settings.events_db)
    runs = RunStore.open(settings.runs_db)
    try:
        with generation_context(settings) as context:
            generator = context.generator(settings, model)
            pipeline = DetectionPipeline(
                generator, context.dictionaries, manifest, store, converter
            )
            run_id = runs.start(RUN_COMMAND, {"model": model, "ttps": len(ttps)})
            outcomes = []
            for i, ttp in enumerate(ttps):
                outcome = pipeline.run(ttp)
                if outcome.result is not None:
                    held = outcome.record.held_out if outcome.record else None
                    runs.record(
                        run_id, f"{i:03d}-{ttp.technique_id}", outcome.result, {"final": held}
                    )
                observer(RunEvent(Step.RULE, outcome_line(outcome), outcome))
                outcomes.append(outcome)
    finally:
        runs.close()
        store.close()
    return run_id, outcomes


def run_report(
    settings: Settings,
    source: str,
    model: str,
    converter: RuleConverter,
    observer: Observer,
) -> RunResult:
    """Extract a report's TTPs and generate, score and convert one rule per TTP.

    Args:
        settings: Paths, limits and the extraction model (``extract_model``).
        source: Report URL (http/https) or local file path.
        model: Rule generation model tag.
        converter: Converts each final rule.
        observer: Called after extraction and after each TTP.

    Raises:
        ForgeError: If the report, the model or a local index or database is unusable.
    """
    started = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
    extraction = extract_report(settings, source, settings.extract_model)
    ttps = [e.ttp for e in extraction.ttps]
    observer(RunEvent(Step.EXTRACT, f"{len(ttps)} TTP(s) extracted from {source}"))
    run_id, outcomes = _generate(settings, model, ttps, converter, observer)
    record = RunRecord(
        source=source,
        extract_model=settings.extract_model,
        model=model,
        started=started,
        ttps=len(ttps),
        rules=tuple(o.record for o in outcomes if o.record is not None),
        not_emitted=tuple(o.not_emitted for o in outcomes if o.not_emitted is not None),
    )
    return RunResult(run_id, record, tuple(outcomes))


def pull_request(result: EmitResult, run: RunRecord) -> PullRequest:
    """The pull request for a run's emitted files: a new branch named after the report.

    Example:
        >>> from pathlib import Path, PurePosixPath
        >>> written = EmitResult(Path("out"), {}, PurePosixPath("reports/run.md"), "body")
        >>> run = RunRecord(
        ...     source="https://example.test/a/aa23-136a?x=1",
        ...     extract_model="e",
        ...     model="m",
        ...     started=datetime.datetime(2026, 1, 2, 3, 4, 5),
        ...     ttps=0,
        ...     rules=(),
        ... )
        >>> pull_request(written, run).branch
        'forge/aa23-136a-20260102030405'
    """
    source = slug(run.source.split("?")[0].rstrip("/").rsplit("/", 1)[-1], "-", "report")
    return PullRequest(
        branch=f"forge/{source[:40]}-{run.started:%Y%m%d%H%M%S}",
        title=f"feat(detections): {len(run.rules)} Sigma rule(s) from {source[:60]}",
        body=result.summary_text,
        files=result.files(),
    )
