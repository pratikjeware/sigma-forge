"""Sigma-Bench ablations (M6): which design choices make generated rules better.

An experiment file (``bench/experiments.yaml``) lists the models and the generation
**context variants** to compare. Every (model, variant) pair is a **cell**: one run of
the M4 detection benchmark over every generation task, with the variant's settings.
Each run also yields the three **repair stages** of M4 (single-shot, static repair,
static + dynamic repair), so one cell answers the repair ablation as well:

1. model A vs B vs C: the same variant across models;
2. no-RAG vs RAG (SigmaHQ examples) vs RAG + field dictionary: the variants;
3. single-shot vs static repair vs static + dynamic repair: the stages of each run.

A cell's record keeps the M4 outcome of every task and adds what M6 reports besides
held-out F1 (README section 10): static pass rate per stage, the field-hallucination
rate of first drafts, attempts per rule, generated tokens and generation time per rule.
Tokens and generation time are the values the Ollama server reported, which are cached
with each answer, so a ``--cached`` rerun reproduces them exactly.
"""

import statistics
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Annotated, Final, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from forge.bench.detection import (
    STAGES,
    DetectionOutcome,
    DetectionSummary,
    Stage,
    detection_outcome,
    summarise_detection,
)
from forge.bench.generation import UNKNOWN_FIELD
from forge.errors import ForgeError
from forge.generate.generator import AttemptKind, GenerationResult
from forge.ingest.load import read_bounded_file
from forge.score import Score

MAX_EXPERIMENTS_BYTES: Final = 64 * 1024
_NS_PER_S: Final = 1_000_000_000
VariantId = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,39}$")]


class AblationError(ForgeError):
    """The experiment file is missing or invalid, or names an unknown model or variant."""


class Variant(BaseModel):
    """What the generator is given besides the behaviour.

    Attributes:
        id: Short name, used in result file names.
        description: What the variant tests, for the results table.
        examples_k: SigmaHQ examples retrieved for the prompt (0: no retrieval).
        show_fields: Whether the prompt lists the field dictionary of the log source.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: VariantId
    description: Annotated[str, Field(min_length=1, max_length=200)]
    examples_k: Annotated[int, Field(ge=0, le=10)]
    show_fields: bool


class Cell(BaseModel):
    """One run of the experiment grid."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    model: str
    variant: Variant


class Experiments(BaseModel):
    """The experiment file: the models and variants to cross."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: Literal[1]
    models: Annotated[
        list[Annotated[str, Field(min_length=1, max_length=200)]], Field(min_length=1)
    ]
    variants: Annotated[list[Variant], Field(min_length=1)]

    def cells(self, models: Iterable[str] = (), variants: Iterable[str] = ()) -> list[Cell]:
        """The cells for these models and variant IDs (all of either when empty), model first.

        Raises:
            AblationError: If a model or variant ID is not in the file.
        """
        wanted_models, wanted_variants = list(models), list(variants)
        unknown = sorted(set(wanted_models) - set(self.models)) + sorted(
            set(wanted_variants) - {v.id for v in self.variants}
        )
        if unknown:
            msg = f"Not in the experiment file: {', '.join(unknown)}"
            raise AblationError(msg)
        return [
            Cell(model=model, variant=variant)
            for model in self.models
            if not wanted_models or model in wanted_models
            for variant in self.variants
            if not wanted_variants or variant.id in wanted_variants
        ]


def load_experiments(path: Path) -> Experiments:
    """Read and validate the experiment file.

    Raises:
        AblationError: If it is unreadable, too large, invalid or repeats a model or variant.
    """
    try:
        raw = yaml.safe_load(read_bounded_file(path, MAX_EXPERIMENTS_BYTES))
        experiments = Experiments.model_validate(raw)
    except (ForgeError, yaml.YAMLError, ValidationError) as exc:
        msg = f"Invalid experiment file {path}: {exc}"
        raise AblationError(msg) from exc
    ids = [v.id for v in experiments.variants]
    for kind, names in (("model", experiments.models), ("variant", ids)):
        if len(names) != len(set(names)):
            msg = f"Duplicate {kind} in {path}"
            raise AblationError(msg)
    return experiments


class CellConfig(BaseModel):
    """The settings a cell ran with (recorded with its result)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    model: str
    variant: Variant
    embed_model: str
    attack_version: str
    sigma_corpus_sha256: str
    max_repairs: int
    max_dynamic_repairs: int
    min_recall: float
    max_false_positives: int
    temperature: float
    seed: int
    num_ctx: int
    think: bool | None


class CellOutcome(BaseModel):
    """One task of a cell: its M4 outcome plus the M6 measurements.

    Attributes:
        detection: Held-out scores per stage and the M4 counts.
        static_repairs: Static repair rounds used.
        field_hallucination: Whether the first draft used a field the log source lacks.
        generation_s: Generation time of all the task's model calls, in seconds.
        failure: Why the last model call was unusable, if it was.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    detection: DetectionOutcome
    static_repairs: int
    field_hallucination: bool
    generation_s: float
    failure: str | None


def cell_outcome(
    task_id: str, result: GenerationResult, held_out: Mapping[Stage, Score | None]
) -> CellOutcome:
    """Summarise one task's generation and held-out scores."""
    first, last = result.attempts[0], result.attempts[-1]
    return CellOutcome(
        detection=detection_outcome(task_id, result, held_out),
        static_repairs=sum(a.kind is AttemptKind.STATIC for a in result.attempts),
        field_hallucination=any(f.code == UNKNOWN_FIELD for f in first.findings),
        generation_s=round(sum(a.eval_duration_ns for a in result.attempts) / _NS_PER_S, 3),
        failure=last.failure,
    )


class CellSummary(BaseModel):
    """Aggregate metrics of a cell.

    Attributes:
        detection: The M4 summary (held-out F1 per stage, repair gain, noise).
        static_pass_rate: Share of tasks with a statically valid rule, per stage.
        zero_hit_rate: Share of tasks whose rule matches no held-out malicious event
            (or that have no valid rule), per stage.
        field_hallucination_rate: Share of first drafts using an unknown field.
        mean_attempts: Model calls per task.
        mean_tokens: Generated tokens per task.
        mean_generation_s: Generation seconds per task.
        failed_calls: Tasks whose last model answer was unusable.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    detection: DetectionSummary
    static_pass_rate: dict[Stage, float]
    zero_hit_rate: dict[Stage, float]
    field_hallucination_rate: float
    mean_attempts: float
    mean_tokens: float
    mean_generation_s: float
    failed_calls: int


def _mean(values: Sequence[float]) -> float:
    return round(statistics.fmean(values), 4) if values else 0.0


def _passed(o: DetectionOutcome, stage: Stage) -> bool:
    return {"single_shot": o.passed_first, "static": o.passed_static, "final": o.passed}[stage]


def _zero_hit(score: Score | None) -> bool:
    return score is None or score.zero_hit


def summarise_cell(outcomes: Sequence[CellOutcome]) -> CellSummary:
    """Aggregate task outcomes (all zeros for no tasks)."""
    det = [o.detection for o in outcomes]
    return CellSummary(
        detection=summarise_detection(det),
        static_pass_rate={s: _mean([float(_passed(o, s)) for o in det]) for s in STAGES},
        zero_hit_rate={
            s: _mean([float(_zero_hit(o.held_out.get(s))) for o in det]) for s in STAGES
        },
        field_hallucination_rate=_mean([float(o.field_hallucination) for o in outcomes]),
        mean_attempts=_mean([float(o.attempts) for o in det]),
        mean_tokens=_mean([float(o.eval_count) for o in det]),
        mean_generation_s=_mean([o.generation_s for o in outcomes]),
        failed_calls=sum(o.failure is not None for o in outcomes),
    )


class CellResult(BaseModel):
    """The record of one cell, written to ``bench/results/m6-<model>-<variant>.json``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    config: CellConfig
    summary: CellSummary
    tasks: list[CellOutcome]


def cell_result(config: CellConfig, outcomes: Sequence[CellOutcome]) -> CellResult:
    """Assemble a cell's record."""
    return CellResult(config=config, summary=summarise_cell(outcomes), tasks=list(outcomes))


def cell_file_name(model_slug: str, variant_id: str) -> str:
    """The result file name of a cell.

    Example:
        >>> cell_file_name("llama3.1-8b", "no-rag")
        'm6-llama3.1-8b-no-rag.json'
    """
    return f"m6-{model_slug}-{variant_id}.json"
