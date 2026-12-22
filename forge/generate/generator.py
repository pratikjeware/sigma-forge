"""The generator node and its static and dynamic repair loop (README M3 and M4).

For one TTP and target log source:

1. retrieve up to ``examples_k`` SigmaHQ rules of the same log source similar to the
   TTP (:class:`~forge.rag.sigma_index.SigmaRetriever`);
2. ask the model for a :class:`~forge.generate.draft.RuleDraft`, giving it the fixed log
   source, the dictionary's allowed fields, the examples and the required tags;
3. render the draft to Sigma YAML in code and run the validator chain;
4. while errors remain and fewer than ``max_repairs`` repairs were made, send the
   errors back as the next user turn (after the model's previous answer) and validate
   the corrected draft; a repair that returns the same draft ends the loop, since the
   next request would be the same one;
5. with a tester (M4), run each statically valid rule on the **dev** split of its
   dataset; while it misses too much or matches benign events
   (:class:`~forge.generate.dynamic.DynamicCriteria`) and fewer than
   ``max_dynamic_repairs`` dynamic repairs were made, send the results and samples back.
   A dynamic repair that breaks static validation goes through static repair again,
   from the same static budget;
6. if no tested draft met the bar, leave out the conditions that match no malicious dev
   event (:mod:`~forge.generate.prune`), then validate and test what remains. This is
   done in code, without a model call.

Every attempt is kept with its findings and dev test, so evaluation can report the
single-shot pass rate, the field-hallucination rate of first drafts and the repair
gain. The final rule is the statically valid attempt with the best dev F1 (the
earliest on ties), so a repair that makes the rule worse on dev is never kept; without
a tester it is the last attempt, as in M3. Calls run at
temperature 0 with JSON-schema output, so they are cached and reproducible. A model
answer that does not match the schema, or a generation the server aborted, ends the
loop for that TTP (asking again would return the same cached answer); connection and
HTTP errors propagate.
"""

import datetime
import logging
import uuid
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import StrEnum
from importlib import resources
from typing import Final, Protocol

from forge.extract.extractor import StructuredChat, fill
from forge.fields.dictionary import FieldDictionary
from forge.generate.draft import DraftError, RuleDraft, RuleMetadata, render_rule
from forge.generate.dynamic import DynamicCriteria, RuleTester, dynamic_repair_messages
from forge.generate.prune import prune, worth_keeping
from forge.llm.client import (
    ChatMessage,
    GenerationOptions,
    LLMGenerationAbortedError,
    LLMSchemaError,
)
from forge.models import TTP
from forge.rag.sigma_index import SigmaRuleDoc
from forge.score import RuleTest
from forge.validate.attack_tags import ExpectedAttack
from forge.validate.chain import RuleValidator
from forge.validate.findings import Finding, error
from forge.validate.logic import ReportText

logger = logging.getLogger(__name__)

_PROMPTS: Final = resources.files("forge.generate") / "prompts"
EVENTS_SHOWN: Final = 15
NO_EXAMPLES: Final = "(none for this log source)"
FAILURE_SCHEMA: Final = "model answer does not match the RuleDraft schema"
FAILURE_ABORTED: Final = "model generation aborted (repetition)"


class ExampleSource(Protocol):
    """What the generator needs from a retriever (``SigmaRetriever`` satisfies it)."""

    def examples(
        self,
        text: str,
        logsource: Mapping[str, object],
        k: int,
        exclude_ids: Collection[str] = (),
    ) -> list[SigmaRuleDoc]:
        """Return similar rules for the log source."""
        ...


@dataclass(frozen=True, slots=True)
class GeneratorConfig:
    """Generator settings.

    Attributes:
        model: Chat model tag.
        options: Sampling options (temperature 0 for evaluation).
        examples_k: SigmaHQ examples shown to the model (0 disables retrieval).
        show_fields: Whether the prompt lists the log source's allowed fields (the
            field dictionary). Off only for the M6 ablation; the validator checks the
            fields either way.
        max_repairs: Static repair rounds over the whole loop (README: at most 3).
        max_dynamic_repairs: Dynamic repair rounds when a tester is given (at most 3).
        criteria: The dev-split bar that triggers a dynamic repair.
        author: ``author`` written into generated rules.
    """

    model: str
    options: GenerationOptions = field(default_factory=GenerationOptions)
    examples_k: int = 3
    show_fields: bool = True
    max_repairs: int = 3
    max_dynamic_repairs: int = 3
    criteria: DynamicCriteria = field(default_factory=DynamicCriteria)
    author: str = "Sigma Forge"


class AttemptKind(StrEnum):
    """Why an attempt was made."""

    FIRST = "first"
    STATIC = "static-repair"
    DYNAMIC = "dynamic-repair"
    PRUNED = "pruned"


@dataclass(slots=True)
class _Budget:
    static: int
    dynamic: int


@dataclass(frozen=True, slots=True)
class _Target:
    """What every attempt for one TTP is rendered for and validated against."""

    dictionary: FieldDictionary
    expected: ExpectedAttack
    report: ReportText


@dataclass(frozen=True, slots=True)
class Attempt:
    """One draft (a model answer, or one pruned in code) and what validation said about it.

    Attributes:
        draft: The model's answer (for ``pruned``, with conditions left out), or ``None``
            if the call failed.
        rule_yaml: The rendered rule, or ``None`` if the draft could not be rendered.
        findings: Validation findings (a ``draft.structure`` error if rendering failed).
        failure: Why the model call failed, if it did.
        eval_count: Tokens generated, as the server reported them (cached with the
            answer; 0 for a failed call or a pruned draft).
        eval_duration_ns: Generation time the server reported, in nanoseconds (cached
            with the answer, so reproducible; 0 for a failed call).
        cached: Whether the answer came from the response cache.
        kind: First draft, static repair, dynamic repair or pruned draft.
        test: The dev-split test of a statically valid rule (M4), if a tester was given.
    """

    draft: RuleDraft | None
    rule_yaml: str | None
    findings: tuple[Finding, ...]
    failure: str | None = None
    eval_count: int = 0
    cached: bool = False
    kind: AttemptKind = AttemptKind.FIRST
    eval_duration_ns: int = 0
    test: RuleTest | None = None

    @property
    def passed(self) -> bool:
        """Whether this attempt produced a rule with no blocking finding."""
        return self.rule_yaml is not None and not any(f.blocking for f in self.findings)


@dataclass(frozen=True, slots=True)
class GenerationResult:
    """Everything the generator did for one TTP.

    Attributes:
        ttp: The input TTP.
        logsource: The target log source label, e.g. ``windows/process_creation``.
        example_ids: SigmaHQ rule IDs shown as examples.
        attempts: The first draft followed by each repair, in order, then pruned drafts.
        selected: Index of the final attempt (see the module docstring); ``-1`` is the last.
    """

    ttp: TTP
    logsource: str
    example_ids: tuple[str, ...]
    attempts: tuple[Attempt, ...]
    selected: int = -1

    @property
    def answers(self) -> tuple[Attempt, ...]:
        """The attempts the model was called for (all but the pruned drafts)."""
        return tuple(a for a in self.attempts if a.kind is not AttemptKind.PRUNED)

    @property
    def final(self) -> Attempt:
        """The attempt whose rule is emitted (or the last one, if none passed)."""
        return self.attempts[self.selected]

    @property
    def passed(self) -> bool:
        """Whether the final attempt passed static validation."""
        return bool(self.attempts) and self.final.passed

    @property
    def passed_first(self) -> bool:
        """Whether the first draft already passed (single-shot)."""
        return bool(self.attempts) and self.attempts[0].passed

    @property
    def static_final(self) -> Attempt:
        """Where static repair alone ended: the first valid attempt, else the last one.

        This is the M3 rule, before any dynamic repair.
        """
        return next((a for a in self.attempts if a.passed), self.attempts[-1])

    @property
    def repairs(self) -> int:
        """Repair rounds used."""
        return max(len(self.answers) - 1, 0)

    @property
    def dynamic_repairs(self) -> int:
        """Dynamic repair rounds used."""
        return sum(a.kind is AttemptKind.DYNAMIC for a in self.attempts)

    @property
    def rule_yaml(self) -> str | None:
        """The final rule when it passed, else ``None`` (failing rules are never emitted)."""
        return self.final.rule_yaml if self.passed else None


def dev_quality(attempt: Attempt) -> float:
    """How good an attempt's dev test was, for choosing the final rule.

    The dev F1; ``1.0`` when the dev split has nothing to find and the rule matched
    nothing; ``-1.0`` when the rule could not run or was not tested.
    """
    score = attempt.test.score if attempt.test is not None else None
    if score is None:
        return -1.0
    return score.f1 if score.f1 is not None else 1.0


def select_final(attempts: Sequence[Attempt]) -> int:
    """Index of the final attempt: the valid, tested one with the best dev quality.

    Ties go to the earliest attempt. Without any tested attempt it is the last one.

    Example:
        >>> select_final([Attempt(None, None, ()), Attempt(None, None, ())])
        1
    """
    tested = [i for i, a in enumerate(attempts) if a.passed and a.test is not None]
    if not tested:
        return len(attempts) - 1
    return max(tested, key=lambda i: (dev_quality(attempts[i]), -i))


def _prompt(name: str) -> str:
    return (_PROMPTS / name).read_text(encoding="utf-8")


def ttp_text(ttp: TTP) -> str:
    """Render a TTP for the prompt and the example query.

    Example:
        >>> from forge.models import LogSource
        >>> t = TTP(
        ...     technique_id="T1033",
        ...     technique_name="System Owner/User Discovery",
        ...     tactic="discovery",
        ...     description="The actor ran whoami /priv.",
        ...     platform="windows",
        ...     suggested_logsource=LogSource(product="windows", category="process_creation"),
        ...     observables=[],
        ...     evidence_quote="ran whoami /priv",
        ...     confidence=1.0,
        ... )
        >>> print(ttp_text(t))
        Technique: T1033 System Owner/User Discovery (tactic: discovery)
        Platform: windows
        Behaviour: The actor ran whoami /priv.
        Evidence: "ran whoami /priv"
    """
    lines = [
        f"Technique: {ttp.technique_id} {ttp.technique_name} (tactic: {ttp.tactic})",
        f"Platform: {ttp.platform}",
        f"Behaviour: {ttp.description}",
        f'Evidence: "{ttp.evidence_quote}"',
    ]
    lines.extend(f"Observable ({o.type}): {o.value}" for o in ttp.observables)
    return "\n".join(lines)


def report_text(ttp: TTP) -> ReportText:
    """The TTP's prose and literal observables, for the validator's report-text check."""
    return ReportText(
        prose=f"{ttp.description}\n{ttp.evidence_quote}",
        observables=tuple(o.value for o in ttp.observables),
    )


def generation_messages(
    ttp: TTP,
    dictionary: FieldDictionary,
    examples: Sequence[SigmaRuleDoc],
    *,
    show_fields: bool = True,
) -> list[ChatMessage]:
    """The system and user messages for a first draft.

    Args:
        ttp: The behaviour to detect.
        dictionary: The target log source and its allowed fields.
        examples: SigmaHQ rules shown as style references.
        show_fields: List the allowed fields. Without them the prompt files ending in
            ``_no_fields`` are used, which differ only by that list and the rule about it.
    """
    suffix = "" if show_fields else "_no_fields"
    shown = "\n".join(f"---\n{e.example.strip()}" for e in examples) or NO_EXAMPLES
    user = fill(
        _prompt(f"generate_user{suffix}.md"),
        logsource=_flow(dictionary.logsource.as_sigma()),
        fields=", ".join(dictionary.fields),
        events=_events(ttp, dictionary),
        examples=shown,
        ttp=ttp_text(ttp),
        tags=", ".join(ExpectedAttack(ttp.technique_id, ttp.tactic).tags),
    )
    return [
        ChatMessage(role="system", content=_prompt(f"generate_system{suffix}.md")),
        ChatMessage(role="user", content=user),
    ]


def _events(ttp: TTP, dictionary: FieldDictionary) -> str:
    """The documented events closest to the behaviour, or nothing without a catalogue."""
    if dictionary.events is None:
        return ""
    found = dictionary.events.search(ttp_text(ttp), EVENTS_SHOWN)
    if not found:
        return ""
    listed = "\n".join(f"- {event}" for event in found)
    return (
        f"\n\nReal {dictionary.events.field} values of this log source that may fit. Use the one "
        f"the behaviour causes; if none fits, use one you are sure exists:\n{listed}"
    )


def repair_messages(
    first: list[ChatMessage], draft: RuleDraft, errors: Sequence[Finding]
) -> list[ChatMessage]:
    """The conversation for a repair: first turn, the failed answer, then its errors."""
    listed = "\n".join(f"- {f.message}" for f in errors)
    return [
        *first,
        ChatMessage(role="assistant", content=draft.model_dump_json()),
        ChatMessage(role="user", content=fill(_prompt("repair_user.md"), errors=listed)),
    ]


def _flow(logsource: Mapping[str, str]) -> str:
    return "{" + ", ".join(f"{k}: {v}" for k, v in logsource.items()) + "}"


class RuleGenerator:
    """Generates and statically validates one Sigma rule per TTP."""

    def __init__(
        self,
        llm: StructuredChat,
        validator: RuleValidator,
        examples: ExampleSource | None,
        config: GeneratorConfig,
        stamp: Callable[[], RuleMetadata] | None = None,
    ) -> None:
        """Create a generator.

        Args:
            llm: Structured-output chat client.
            validator: The static validator chain.
            examples: SigmaHQ retriever, or ``None`` to generate without examples.
            config: Model, options and loop limits.
            stamp: Source of each rendered rule's ``id``, ``date`` and ``author``;
                defaults to a random UUID 4, today's date and ``config.author``.
        """
        self._llm = llm
        self._validator = validator
        self._examples = examples
        self._config = config
        self._stamp = stamp or (
            lambda: RuleMetadata(id=uuid.uuid4(), date=datetime.date.today(), author=config.author)
        )

    def generate(
        self,
        ttp: TTP,
        dictionary: FieldDictionary,
        exclude_ids: Collection[str] = (),
        tester: RuleTester | None = None,
    ) -> GenerationResult:
        """Draft, validate and repair a rule for ``ttp`` in ``dictionary``'s log source.

        Args:
            ttp: The behaviour to detect.
            dictionary: The target log source and its fields.
            exclude_ids: SigmaHQ rule IDs never to show as examples.
            tester: Tests valid rules on the dev split for dynamic repair; ``None``
                stops at static validation (M3).

        Returns:
            The attempts; ``result.rule_yaml`` is set only if the final one passed.
        """
        examples = self._retrieve(ttp, dictionary, exclude_ids)
        first = generation_messages(ttp, dictionary, examples, show_fields=self._config.show_fields)
        target = _Target(dictionary, ExpectedAttack(ttp.technique_id, ttp.tactic), report_text(ttp))
        budget = _Budget(
            static=self._config.max_repairs,
            dynamic=self._config.max_dynamic_repairs if tester is not None else 0,
        )
        attempts: list[Attempt] = []
        step: tuple[list[ChatMessage], AttemptKind] | None = (first, AttemptKind.FIRST)
        while step is not None:
            attempt = _tested(self._attempt(step[0], target, step[1]), tester)
            repeated = bool(attempts) and attempt.draft == attempts[-1].draft
            attempts.append(attempt)
            # A repair that returns the draft it was asked to fix would be asked the
            # same question again, which gets the same (cached) answer: stop instead.
            step = None if repeated else self._next_step(first, attempt, budget)
        if tester is not None:
            attempts.extend(self._pruned(attempts, target, tester))
        return GenerationResult(
            ttp=ttp,
            logsource=dictionary.logsource.label,
            example_ids=tuple(e.id for e in examples),
            attempts=tuple(attempts),
            selected=select_final(attempts),
        )

    def _pruned(
        self, attempts: Sequence[Attempt], target: _Target, tester: RuleTester
    ) -> list[Attempt]:
        """Pruned versions of the tested drafts, if none of the drafts met the bar."""
        tested = [(a.draft, a.test) for a in attempts if a.draft is not None and a.test is not None]
        if any(not self._config.criteria.problems(test) for _, test in tested):
            return []
        found: list[Attempt] = []
        for draft, test in tested:
            pruned = prune(draft, test.conditions)
            if pruned is None or any(a.draft == pruned for a in (*attempts, *found)):
                continue
            attempt = _tested(self._check(pruned, target, AttemptKind.PRUNED), tester)
            if attempt.test is not None and worth_keeping(attempt.test.score):
                found.append(attempt)
        return found

    def _next_step(
        self, first: list[ChatMessage], attempt: Attempt, budget: _Budget
    ) -> tuple[list[ChatMessage], AttemptKind] | None:
        """The next call to make after ``attempt``, or ``None`` to stop."""
        if attempt.draft is None:
            return None
        if not attempt.passed:
            if budget.static == 0:
                return None
            budget.static -= 1
            errors = [f for f in attempt.findings if f.blocking]
            return repair_messages(first, attempt.draft, errors), AttemptKind.STATIC
        if attempt.test is None or budget.dynamic == 0:
            return None
        problems = self._config.criteria.problems(attempt.test)
        if not problems:
            return None
        budget.dynamic -= 1
        messages = dynamic_repair_messages(first, attempt.draft, problems, attempt.test)
        return messages, AttemptKind.DYNAMIC

    def _retrieve(
        self, ttp: TTP, dictionary: FieldDictionary, exclude_ids: Collection[str]
    ) -> list[SigmaRuleDoc]:
        if self._examples is None or self._config.examples_k == 0:
            return []
        return self._examples.examples(
            ttp_text(ttp), dictionary.logsource.as_sigma(), self._config.examples_k, exclude_ids
        )

    def _attempt(
        self,
        messages: list[ChatMessage],
        target: _Target,
        kind: AttemptKind,
    ) -> Attempt:
        try:
            answer = self._llm.chat_structured(
                self._config.model, messages, RuleDraft, self._config.options
            )
        except (LLMSchemaError, LLMGenerationAbortedError) as exc:
            failure = (
                FAILURE_ABORTED if isinstance(exc, LLMGenerationAbortedError) else FAILURE_SCHEMA
            )
            logger.warning("unusable rule draft", extra={"reason": failure, "error": str(exc)})
            return Attempt(draft=None, rule_yaml=None, findings=(), failure=failure, kind=kind)
        return replace(
            self._check(answer.value, target, kind),
            eval_count=answer.eval_count,
            eval_duration_ns=answer.eval_duration_ns,
            cached=answer.cached,
        )

    def _check(self, draft: RuleDraft, target: _Target, kind: AttemptKind) -> Attempt:
        """Render a draft and run the static checks on the rule."""
        try:
            rule_yaml = render_rule(draft, target.dictionary.logsource.as_sigma(), self._stamp())
        except DraftError as exc:
            findings = (error("draft.structure", str(exc)),)
            return Attempt(draft=draft, rule_yaml=None, findings=findings, kind=kind)
        report = self._validator.validate(rule_yaml, target.expected, target.report)
        return Attempt(draft=draft, rule_yaml=rule_yaml, findings=report.findings, kind=kind)


def _tested(attempt: Attempt, tester: RuleTester | None) -> Attempt:
    """The attempt with its dev test, if it is valid and there is a tester."""
    if tester is None or not attempt.passed or attempt.rule_yaml is None:
        return attempt
    return replace(attempt, test=tester.test(attempt.rule_yaml))
