"""Generate a rule for every generation task and measure static validity (M3).

The tasks (``bench/generation/tasks.yaml``) are one TTP per labelled dataset; M4 will
replay the generated rules against those datasets. For each task the generator drafts a
rule, validates it and repairs it at most ``max_repairs`` times. The record keeps, per
task, whether the first draft and the final rule passed, the error codes before and
after repair and whether the first draft used a field the log source does not have.

Metrics (README section 10):

* **static pass rate**: share of tasks whose final rule has no validation error (the
  M3 acceptance bar is 0.85); the single-shot rate uses the first draft only;
* **field hallucination rate**: share of tasks whose first draft references at least
  one field outside the log source's dictionary (``fields.unknown``).

The dataset's reference rule is never shown to the model as an example.
"""

import datetime
import hashlib
import uuid
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Final

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from forge.attack.catalog import AttackCatalog
from forge.errors import ForgeError
from forge.fields.dictionary import DictionaryLogSource
from forge.generate.draft import RuleMetadata
from forge.generate.generator import GenerationResult
from forge.models import TTP, LogSource, Observable, Platform

MAX_TASKS_BYTES: Final = 1024 * 1024
ACCEPTANCE_PASS_RATE: Final = 0.85
UNKNOWN_FIELD: Final = "fields.unknown"
_PLATFORMS: Final[dict[str, Platform]] = {
    "windows": "windows",
    "linux": "linux",
    "macos": "macos",
    "aws": "aws",
    "azure": "azure",
    "gcp": "gcp",
    "okta": "okta",
    "m365": "m365",
}


class GenerationBenchError(ForgeError):
    """The task file is missing or invalid, or a task cannot be turned into a TTP."""


class GenerationTask(BaseModel):
    """One TTP to generate a rule for.

    Attributes:
        id: The dataset ID in ``datasets/manifest.yaml`` the rule will be scored on.
        technique_id: Current ATT&CK technique.
        tactic: Tactic short name.
        logsource: Target log source (must have a field dictionary).
        description: The behaviour, as a report would state it.
        observables: Artefacts a report would name.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: Annotated[str, Field(min_length=1, max_length=100)]
    technique_id: Annotated[str, Field(pattern=r"^T\d{4}(\.\d{3})?$")]
    tactic: Annotated[str, Field(min_length=1, max_length=40)]
    logsource: DictionaryLogSource
    description: Annotated[str, Field(min_length=1, max_length=2000)]
    observables: list[Observable] = []


class TaskFile(BaseModel):
    """The task file."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: int
    tasks: list[GenerationTask]

    def select(self, only: Iterable[str] = ()) -> list[GenerationTask]:
        """The tasks with these IDs (all tasks when ``only`` is empty).

        Raises:
            GenerationBenchError: If an ID names no task.
        """
        wanted = list(only)
        unknown = sorted(set(wanted) - {t.id for t in self.tasks})
        if unknown:
            msg = f"Unknown generation task(s): {', '.join(unknown)}"
            raise GenerationBenchError(msg)
        return [t for t in self.tasks if not wanted or t.id in wanted]


def load_tasks(path: Path) -> TaskFile:
    """Read and validate the task file.

    Raises:
        GenerationBenchError: If the file is missing, too large, invalid or repeats an ID.
    """
    try:
        if path.stat().st_size > MAX_TASKS_BYTES:
            msg = f"Task file {path} is larger than {MAX_TASKS_BYTES} bytes"
            raise GenerationBenchError(msg)
        tasks = TaskFile.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except (OSError, yaml.YAMLError, ValidationError) as exc:
        msg = f"Cannot load generation tasks from {path}: {exc}"
        raise GenerationBenchError(msg) from exc
    ids = [t.id for t in tasks.tasks]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        msg = f"Duplicate generation task IDs in {path}: {', '.join(duplicates)}"
        raise GenerationBenchError(msg)
    return tasks


def task_ttp(task: GenerationTask, catalog: AttackCatalog) -> TTP:
    """The TTP the generator receives for a task.

    The behaviour statement doubles as the evidence quote, as there is no report.

    Raises:
        GenerationBenchError: If the technique is not current in the catalogue, the
            tactic is not one of its tactics, or the product is not a known platform.
    """
    technique = catalog.get(task.technique_id)
    if technique is None or not technique.active:
        msg = f"Task {task.id}: {task.technique_id} is not a current ATT&CK technique"
        raise GenerationBenchError(msg)
    if task.tactic not in technique.tactics:
        msg = f"Task {task.id}: {task.tactic} is not a tactic of {task.technique_id}"
        raise GenerationBenchError(msg)
    platform = _PLATFORMS.get(task.logsource.product)
    if platform is None:
        msg = f"Task {task.id}: product {task.logsource.product!r} is not a known platform"
        raise GenerationBenchError(msg)
    return TTP(
        technique_id=technique.id,
        technique_name=technique.name,
        tactic=task.tactic,
        description=task.description,
        platform=platform,
        suggested_logsource=LogSource(**task.logsource.as_sigma()),
        observables=list(task.observables),
        evidence_quote=task.description,
        confidence=1.0,
    )


def task_stamp(task_id: str, author: str, date: datetime.date) -> Callable[[], RuleMetadata]:
    """Rule metadata for a task: a UUID 4 derived from the task ID, so reruns keep it."""
    digest = hashlib.sha256(task_id.encode()).digest()[:16]
    meta = RuleMetadata(id=uuid.UUID(bytes=digest, version=4), date=date, author=author)
    return lambda: meta


class TaskOutcome(BaseModel):
    """What happened for one task."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    technique_id: str
    logsource: str
    passed_first: bool
    passed: bool
    repairs: int
    field_hallucination: bool
    first_errors: list[str]
    final_errors: list[str]
    final_warnings: list[str]
    failure: str | None
    example_ids: list[str]
    eval_count: int


class GenerationSummary(BaseModel):
    """Aggregate metrics over a set of tasks."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tasks: int
    passed_first: int
    passed: int
    static_pass_rate_first: float
    static_pass_rate: float
    field_hallucination_rate: float
    mean_repairs: float
    failed_calls: int
    first_error_codes: dict[str, int]
    final_error_codes: dict[str, int]
    by_logsource: dict[str, int]
    passed_by_logsource: dict[str, int]


class GenerationBenchResult(BaseModel):
    """The record written to ``bench/results/m3-generation-<model>.json``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    model: str
    embed_model: str
    attack_version: str
    sigma_corpus_sha256: str
    examples_k: int
    max_repairs: int
    temperature: float
    seed: int
    num_ctx: int
    think: bool | None
    summary: GenerationSummary
    tasks: list[TaskOutcome]

    @property
    def meets_acceptance(self) -> bool:
        """Whether the static pass rate reaches the M3 bar (0.85)."""
        return self.summary.static_pass_rate >= ACCEPTANCE_PASS_RATE


@dataclass(frozen=True, slots=True)
class GenerationBenchConfig:
    """Settings recorded with the result (see :class:`GenerationBenchResult`)."""

    model: str
    embed_model: str
    attack_version: str
    sigma_corpus_sha256: str
    examples_k: int
    max_repairs: int
    temperature: float
    seed: int
    num_ctx: int
    think: bool | None = None


def outcome(task: GenerationTask, result: GenerationResult) -> TaskOutcome:
    """Summarise one generation result."""
    first, last = result.attempts[0], result.attempts[-1]
    return TaskOutcome(
        id=task.id,
        technique_id=result.ttp.technique_id,
        logsource=result.logsource,
        passed_first=result.passed_first,
        passed=result.passed,
        repairs=result.repairs,
        field_hallucination=any(f.code == UNKNOWN_FIELD for f in first.findings),
        first_errors=sorted({f.code for f in first.findings if f.blocking}),
        final_errors=sorted({f.code for f in last.findings if f.blocking}),
        final_warnings=sorted({f.code for f in last.findings if not f.blocking}),
        failure=last.failure,
        example_ids=list(result.example_ids),
        eval_count=sum(a.eval_count for a in result.attempts),
    )


def summarise(outcomes: list[TaskOutcome]) -> GenerationSummary:
    """Aggregate task outcomes."""
    n = len(outcomes)
    first = Counter(code for o in outcomes for code in o.first_errors)
    final = Counter(code for o in outcomes for code in o.final_errors)
    return GenerationSummary(
        tasks=n,
        passed_first=sum(o.passed_first for o in outcomes),
        passed=sum(o.passed for o in outcomes),
        static_pass_rate_first=_rate(sum(o.passed_first for o in outcomes), n),
        static_pass_rate=_rate(sum(o.passed for o in outcomes), n),
        field_hallucination_rate=_rate(sum(o.field_hallucination for o in outcomes), n),
        mean_repairs=_rate(sum(o.repairs for o in outcomes), n),
        failed_calls=sum(o.failure is not None for o in outcomes),
        first_error_codes=dict(sorted(first.items())),
        final_error_codes=dict(sorted(final.items())),
        by_logsource=dict(sorted(Counter(o.logsource for o in outcomes).items())),
        passed_by_logsource=dict(
            sorted(Counter(o.logsource for o in outcomes if o.passed).items())
        ),
    )


def _rate(part: int, whole: int) -> float:
    return round(part / whole, 4) if whole else 0.0


def bench_result(
    outcomes: list[TaskOutcome], config: GenerationBenchConfig
) -> GenerationBenchResult:
    """Assemble the record from task outcomes and the run's settings."""
    return GenerationBenchResult(
        model=config.model,
        embed_model=config.embed_model,
        attack_version=config.attack_version,
        sigma_corpus_sha256=config.sigma_corpus_sha256,
        examples_k=config.examples_k,
        max_repairs=config.max_repairs,
        temperature=config.temperature,
        seed=config.seed,
        num_ctx=config.num_ctx,
        think=config.think,
        summary=summarise(outcomes),
        tasks=outcomes,
    )


def run_tasks(
    tasks: Iterable[GenerationTask], generate: Callable[[GenerationTask], GenerationResult]
) -> Iterator[tuple[TaskOutcome, GenerationResult]]:
    """Generate for each task in order, yielding as each finishes (for progress output)."""
    for task in tasks:
        result = generate(task)
        yield outcome(task, result), result
