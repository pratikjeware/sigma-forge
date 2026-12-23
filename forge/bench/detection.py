"""Score generated rules on held-out data and measure the repair gain (M4).

For each generation task (one per labelled dataset) the rule generator runs with a
tester bound to the dataset's **dev** split, so dynamic repair only ever sees dev
events. After the loop, three rules per task are scored on the **held-out** split:

* ``single_shot``: the first draft, if it passed static validation;
* ``static``: where static repair alone ended (the M3 rule);
* ``final``: the attempt selected after dynamic repair and pruning (best dev F1).

A stage without a valid rule, or whose rule cannot run, scores F1 0 and counts as
zero-hit. Metrics (README section 10): median and mean held-out F1 per stage, the
zero-hit rate and mean noise of the final rules, and the **repair gain** (per-task
held-out F1 of ``final`` minus ``single_shot``). The M4 acceptance asks for the median
held-out F1 and a measurable gain over single-shot: here, a positive mean gain with
more tasks improved than worsened.

:func:`reference_record` scores each dataset's SigmaHQ reference rule the same way,
which needs no model and gives the baseline a generated rule is compared with.
"""

import statistics
from collections.abc import Iterable, Mapping, Sequence
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict

from forge.generate.generator import AttemptKind, GenerationResult
from forge.score import Score

Stage = Literal["single_shot", "static", "final"]
STAGES: Final[tuple[Stage, ...]] = ("single_shot", "static", "final")


def stage_rules(result: GenerationResult) -> dict[Stage, str | None]:
    """The rule of each stage (``None`` where that stage has no valid rule)."""
    first = result.attempts[0]
    static = result.static_final
    return {
        "single_shot": first.rule_yaml if first.passed else None,
        "static": static.rule_yaml if static.passed else None,
        "final": result.rule_yaml,
    }


def held_out_f1(score: Score | None) -> float:
    """Held-out F1 counting a missing or failed rule as 0.

    Example:
        >>> held_out_f1(None), held_out_f1(Score.from_counts(2, 10, 1, 0))
        (0.0, 0.6667)
    """
    return score.f1 if score is not None and score.f1 is not None else 0.0


class DetectionOutcome(BaseModel):
    """What happened for one task."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    technique_id: str
    logsource: str
    passed_first: bool
    passed_static: bool
    passed: bool
    attempts: int
    dynamic_repairs: int
    final_attempt: int
    dev: Score | None
    held_out: dict[Stage, Score | None]
    f1: dict[Stage, float]
    eval_count: int
    pruned: bool = False


def detection_outcome(
    task_id: str, result: GenerationResult, held_out: Mapping[Stage, Score | None]
) -> DetectionOutcome:
    """Summarise one task's generation and held-out scores."""
    final = result.final
    return DetectionOutcome(
        id=task_id,
        technique_id=result.ttp.technique_id,
        logsource=result.logsource,
        passed_first=result.passed_first,
        passed_static=result.static_final.passed,
        passed=result.passed,
        attempts=len(result.answers),
        dynamic_repairs=result.dynamic_repairs,
        pruned=final.kind is AttemptKind.PRUNED,
        final_attempt=result.selected % len(result.attempts),
        dev=final.test.score if final.test is not None else None,
        held_out=dict(held_out),
        f1={stage: held_out_f1(held_out.get(stage)) for stage in STAGES},
        eval_count=sum(a.eval_count for a in result.attempts),
    )


class DetectionSummary(BaseModel):
    """Aggregate metrics over the tasks."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tasks: int
    median_f1: dict[Stage, float]
    mean_f1: dict[Stage, float]
    zero_hit_rate: float
    mean_noise_per_10k: float
    mean_gain: float
    median_gain: float
    improved: int
    worsened: int
    unchanged: int
    mean_dynamic_repairs: float


def _round(value: float) -> float:
    return round(value, 4)


def summarise_detection(outcomes: Sequence[DetectionOutcome]) -> DetectionSummary:
    """Aggregate task outcomes (all zeros for no tasks)."""
    gains = [o.f1["final"] - o.f1["single_shot"] for o in outcomes]
    finals = [o.held_out.get("final") for o in outcomes]
    noise = [s.noise_per_10k for s in finals if s is not None and s.noise_per_10k is not None]
    n = len(outcomes)
    return DetectionSummary(
        tasks=n,
        median_f1={s: _round(_median([o.f1[s] for o in outcomes])) for s in STAGES},
        mean_f1={s: _round(_mean([o.f1[s] for o in outcomes])) for s in STAGES},
        zero_hit_rate=_round(_mean([float(s is None or s.zero_hit) for s in finals])),
        mean_noise_per_10k=_round(_mean(noise)),
        mean_gain=_round(_mean(gains)),
        median_gain=_round(_median(gains)),
        improved=sum(g > 0 for g in gains),
        worsened=sum(g < 0 for g in gains),
        unchanged=sum(g == 0 for g in gains),
        mean_dynamic_repairs=_round(_mean([float(o.dynamic_repairs) for o in outcomes])),
    )


def _mean(values: Sequence[float]) -> float:
    return statistics.fmean(values) if values else 0.0


def _median(values: Sequence[float]) -> float:
    return float(statistics.median(values)) if values else 0.0


class DetectionBenchConfig(BaseModel):
    """The settings a detection run used (recorded with its result)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    model: str
    embed_model: str
    attack_version: str
    sigma_corpus_sha256: str
    examples_k: int
    max_repairs: int
    max_dynamic_repairs: int
    min_recall: float
    max_false_positives: int
    temperature: float
    seed: int
    num_ctx: int
    think: bool | None


class DetectionBenchResult(BaseModel):
    """The record written to ``bench/results/m4-detection-<model>.json``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    config: DetectionBenchConfig
    summary: DetectionSummary
    tasks: list[DetectionOutcome]

    @property
    def meets_acceptance(self) -> bool:
        """Whether repair measurably improves held-out F1 over single-shot (M4)."""
        s = self.summary
        return s.mean_gain > 0 and s.improved > s.worsened


class ReferenceOutcome(BaseModel):
    """A dataset's SigmaHQ reference rule scored on both splits."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    reference_rule: str
    rule_sha256: str
    dev: Score | None
    held_out: Score | None
    error: str | None


class ReferenceSummary(BaseModel):
    """Aggregate held-out metrics of the reference rules."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rules: int
    median_f1: float
    mean_f1: float
    zero_hit_rate: float
    mean_noise_per_10k: float


class ReferenceResult(BaseModel):
    """The record written to ``bench/results/m4-reference.json``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    summary: ReferenceSummary
    rules: list[ReferenceOutcome]


def reference_record(outcomes: Iterable[ReferenceOutcome]) -> ReferenceResult:
    """Assemble the reference baseline from per-dataset outcomes."""
    rules = list(outcomes)
    f1 = [held_out_f1(o.held_out) for o in rules]
    noise = [
        o.held_out.noise_per_10k
        for o in rules
        if o.held_out is not None and o.held_out.noise_per_10k is not None
    ]
    summary = ReferenceSummary(
        rules=len(rules),
        median_f1=_round(_median(f1)),
        mean_f1=_round(_mean(f1)),
        zero_hit_rate=_round(
            _mean([float(o.held_out is None or o.held_out.zero_hit) for o in rules])
        ),
        mean_noise_per_10k=_round(_mean(noise)),
    )
    return ReferenceResult(summary=summary, rules=rules)
