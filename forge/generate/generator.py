"""The generator node and its static repair loop (README M3).

For one TTP and target log source:

1. retrieve up to ``examples_k`` SigmaHQ rules of the same log source similar to the
   TTP (:class:`~forge.rag.sigma_index.SigmaRetriever`);
2. ask the model for a :class:`~forge.generate.draft.RuleDraft`, giving it the fixed log
   source, the dictionary's allowed fields, the examples and the required tags;
3. render the draft to Sigma YAML in code and run the validator chain;
4. while errors remain and fewer than ``max_repairs`` repairs were made, append the
   model's answer and its errors to the conversation as the next turns and validate
   the corrected draft. The conversation keeps every earlier draft and its errors.

Every attempt is kept with its findings, so evaluation can report the single-shot pass
rate, the field-hallucination rate of first drafts and the repair gain. Calls run at
temperature 0 with JSON-schema output, so they are cached and reproducible. A model
answer that does not match the schema, or a generation the server aborted, ends the
loop for that TTP (asking again would return the same cached answer); connection and
HTTP errors propagate.
"""

import datetime
import logging
import uuid
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from importlib import resources
from typing import Final, Protocol

from forge.extract.extractor import StructuredChat, fill
from forge.fields.dictionary import FieldDictionary
from forge.generate.draft import DraftError, RuleDraft, RuleMetadata, render_rule
from forge.llm.client import (
    ChatMessage,
    GenerationOptions,
    LLMGenerationAbortedError,
    LLMSchemaError,
)
from forge.models import TTP
from forge.rag.sigma_index import SigmaRuleDoc
from forge.validate.attack_tags import ExpectedAttack
from forge.validate.chain import RuleValidator
from forge.validate.findings import Finding, error

logger = logging.getLogger(__name__)

_PROMPTS: Final = resources.files("forge.generate") / "prompts"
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
        max_repairs: Repair rounds after the first draft (README: at most 3).
        author: ``author`` written into generated rules.
    """

    model: str
    options: GenerationOptions = field(default_factory=GenerationOptions)
    examples_k: int = 3
    max_repairs: int = 3
    author: str = "Sigma Forge"


@dataclass(frozen=True, slots=True)
class Attempt:
    """One model answer and what validation said about it.

    Attributes:
        draft: The model's answer, or ``None`` if the call failed.
        rule_yaml: The rendered rule, or ``None`` if the draft could not be rendered.
        findings: Validation findings (a ``draft.structure`` error if rendering failed).
        failure: Why the model call failed, if it did.
        eval_count: Tokens generated (0 for a cached or failed call).
        cached: Whether the answer came from the response cache.
    """

    draft: RuleDraft | None
    rule_yaml: str | None
    findings: tuple[Finding, ...]
    failure: str | None = None
    eval_count: int = 0
    cached: bool = False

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
        attempts: The first draft followed by each repair, in order.
    """

    ttp: TTP
    logsource: str
    example_ids: tuple[str, ...]
    attempts: tuple[Attempt, ...]

    @property
    def passed(self) -> bool:
        """Whether the last attempt passed static validation."""
        return bool(self.attempts) and self.attempts[-1].passed

    @property
    def passed_first(self) -> bool:
        """Whether the first draft already passed (single-shot)."""
        return bool(self.attempts) and self.attempts[0].passed

    @property
    def repairs(self) -> int:
        """Repair rounds used."""
        return max(len(self.attempts) - 1, 0)

    @property
    def rule_yaml(self) -> str | None:
        """The final rule when it passed, else ``None`` (failing rules are never emitted)."""
        return self.attempts[-1].rule_yaml if self.passed else None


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


def generation_messages(
    ttp: TTP, dictionary: FieldDictionary, examples: Sequence[SigmaRuleDoc]
) -> list[ChatMessage]:
    """The system and user messages for a first draft."""
    shown = "\n".join(f"---\n{e.example.strip()}" for e in examples) or NO_EXAMPLES
    user = fill(
        _prompt("generate_user.md"),
        logsource=_flow(dictionary.logsource.as_sigma()),
        fields=", ".join(dictionary.fields),
        examples=shown,
        ttp=ttp_text(ttp),
        tags=", ".join(ExpectedAttack(ttp.technique_id, ttp.tactic).tags),
    )
    return [
        ChatMessage(role="system", content=_prompt("generate_system.md")),
        ChatMessage(role="user", content=user),
    ]


def repair_messages(
    conversation: list[ChatMessage], draft: RuleDraft, errors: Sequence[Finding]
) -> list[ChatMessage]:
    """The conversation so far, then the failed answer and its errors.

    The whole history is kept, not only the latest draft: at temperature 0 a model that
    returns its previous draft unchanged would otherwise get the identical request (and
    the identical, cached answer) on every later turn (ADR 0018).
    """
    listed = "\n".join(f"- {f.message}" for f in errors)
    return [
        *conversation,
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
        self, ttp: TTP, dictionary: FieldDictionary, exclude_ids: Collection[str] = ()
    ) -> GenerationResult:
        """Draft, validate and repair a rule for ``ttp`` in ``dictionary``'s log source.

        Args:
            ttp: The behaviour to detect.
            dictionary: The target log source and its fields.
            exclude_ids: SigmaHQ rule IDs never to show as examples.

        Returns:
            The attempts; ``result.rule_yaml`` is set only if the last one passed.
        """
        examples = self._retrieve(ttp, dictionary, exclude_ids)
        first = generation_messages(ttp, dictionary, examples)
        expected = ExpectedAttack(ttp.technique_id, ttp.tactic)
        attempts: list[Attempt] = []
        messages = first
        for _ in range(self._config.max_repairs + 1):
            attempt = self._attempt(messages, dictionary, expected)
            attempts.append(attempt)
            if attempt.passed or attempt.draft is None:
                break
            messages = repair_messages(
                messages, attempt.draft, [f for f in attempt.findings if f.blocking]
            )
        return GenerationResult(
            ttp=ttp,
            logsource=dictionary.logsource.label,
            example_ids=tuple(e.id for e in examples),
            attempts=tuple(attempts),
        )

    def _retrieve(
        self, ttp: TTP, dictionary: FieldDictionary, exclude_ids: Collection[str]
    ) -> list[SigmaRuleDoc]:
        if self._examples is None or self._config.examples_k == 0:
            return []
        return self._examples.examples(
            ttp_text(ttp), dictionary.logsource.as_sigma(), self._config.examples_k, exclude_ids
        )

    def _attempt(
        self, messages: list[ChatMessage], dictionary: FieldDictionary, expected: ExpectedAttack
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
            return Attempt(draft=None, rule_yaml=None, findings=(), failure=failure)
        draft = answer.value
        try:
            rule_yaml = render_rule(draft, dictionary.logsource.as_sigma(), self._stamp())
        except DraftError as exc:
            return Attempt(
                draft=draft,
                rule_yaml=None,
                findings=(error("draft.structure", str(exc)),),
                eval_count=answer.eval_count,
                cached=answer.cached,
            )
        report = self._validator.validate(rule_yaml, expected)
        return Attempt(
            draft=draft,
            rule_yaml=rule_yaml,
            findings=report.findings,
            eval_count=answer.eval_count,
            cached=answer.cached,
        )
