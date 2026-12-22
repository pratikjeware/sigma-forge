"""What the pipeline knows about one emitted rule and one run (M5).

:class:`RuleRecord` holds everything the emitter writes for a rule: the rule itself,
the TTP and evidence it came from, its dev and held-out scores, its conversions and its
test events. :class:`RunRecord` is one ``forge run``: the source report, the emitted
rules and the TTPs that produced no rule, with the reason.
"""

import datetime
from dataclasses import dataclass
from pathlib import PurePosixPath

from pydantic import BaseModel, ConfigDict

from forge.convert.targets import Conversion, ConversionStatus
from forge.models import TTP
from forge.score import Score


class RuleRecord(BaseModel):
    """One statically valid rule, ready to emit.

    Attributes:
        rule_id: The rule's ``id`` (UUID).
        title: The rule's ``title``.
        rule_yaml: The rule as validated.
        ttp: The TTP it detects, with the report's evidence.
        logsource: Log source label, e.g. ``windows/process_creation``.
        logsource_note: How the model's suggested log source was mapped, when it was not
            an exact match (ADR 0027).
        dataset_id: The labelled dataset it was tested on, if there is one.
        dev: Its score on the dataset's dev split (what repair saw).
        held_out: Its score on the held-out split (never seen by repair).
        attempts: Model answers used (first draft plus repairs).
        static_repairs: Repairs after validation errors.
        dynamic_repairs: Repairs after dev-split test results.
        pruned: Whether conditions that matched no malicious dev event were left out of
            the model's draft (ADR 0031).
        warnings: Non-blocking validation findings, as ``code: message``.
        conversions: The rule in each target query language.
        positive: Test events the rule matches.
        negative: Test events the rule does not match.
        tests_note: Why the test lists are empty or short, if they are.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str
    title: str
    rule_yaml: str
    ttp: TTP
    logsource: str
    logsource_note: str | None = None
    dataset_id: str | None
    dev: Score | None
    held_out: Score | None
    attempts: int
    static_repairs: int
    dynamic_repairs: int
    pruned: bool = False
    warnings: tuple[str, ...] = ()
    conversions: tuple[Conversion, ...] = ()
    positive: tuple[dict[str, object], ...] = ()
    negative: tuple[dict[str, object], ...] = ()
    tests_note: str | None = None

    @property
    def converted(self) -> int:
        """How many targets converted successfully."""
        return sum(c.status is ConversionStatus.OK for c in self.conversions)


class NotEmitted(BaseModel):
    """A TTP that produced no rule.

    Attributes:
        technique_id: The TTP's technique.
        tactic: Its tactic.
        reason: Why no rule was emitted.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    technique_id: str
    tactic: str
    reason: str


class RunRecord(BaseModel):
    """One ``forge run``.

    Attributes:
        source: The report URL or path.
        extract_model: The chat model that extracted the TTPs.
        model: The chat model that generated the rules.
        started: When the run started (UTC).
        ttps: TTPs extracted from the report.
        rules: The emitted rules, in TTP order.
        not_emitted: TTPs without a rule, with the reason.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    source: str
    extract_model: str
    model: str
    started: datetime.datetime
    ttps: int
    rules: tuple[RuleRecord, ...]
    not_emitted: tuple[NotEmitted, ...] = ()


@dataclass(frozen=True, slots=True)
class RulePaths:
    """Where one rule's files go, relative to the output directory.

    Attributes:
        rule: ``rules/<tactic>/<title_slug>.yml``.
        positive: ``tests/<id>/positive.json``.
        negative: ``tests/<id>/negative.json``.
        report: ``reports/<id>.md``.
    """

    rule: PurePosixPath
    positive: PurePosixPath
    negative: PurePosixPath
    report: PurePosixPath

    def all(self) -> tuple[PurePosixPath, ...]:
        """Every path, in write order."""
        return (self.rule, self.positive, self.negative, self.report)
