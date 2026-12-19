"""The TTP extractor node: chunk -> behaviours -> candidates -> technique mapping -> TTPs.

Extraction runs in two steps (ADR 0013):

1. **Behaviours.** The model lists what the attacker did, each with a word-for-word
   evidence quote, platform, log source, observables and an optional technique guess.
   Behaviours whose quote is not in the chunk are rejected: this is the main defence
   against hallucinated activity.
2. **Mapping.** Each surviving behaviour is embedded and gets its own top-k candidate
   techniques from the ATT&CK index (plus the model's guess when it is a valid ID). One
   short model call per behaviour picks zero to three of *its* candidates with a tactic
   and a confidence. A pick outside the candidates is rejected.

Picks then pass the ATT&CK validators (:mod:`forge.attack.validate`: exists, revoked IDs
replaced, not deprecated, tactic matches) and a confidence range check. Accepted TTPs
are merged across chunks by technique ID. Both calls run at temperature 0 with
JSON-schema output, so they are cached and reproducible. Every rejection is kept with
its reason, so evaluation shows where recall is lost.
"""

import logging
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from importlib import resources
from typing import Final, Protocol

from pydantic import BaseModel

from forge.attack.catalog import AttackCatalog, Technique
from forge.attack.validate import check_technique
from forge.ingest.chunk import Chunk
from forge.llm.client import ChatMessage, GenerationOptions, StructuredResult
from forge.models import TTP, BehaviourAnswer, MappingAnswer, Observable, RawBehaviour, RawMapping

logger = logging.getLogger(__name__)

MAX_OBSERVABLES: Final = 20
_PROMPTS: Final = resources.files("forge.extract") / "prompts"
_ELLIPSIS: Final = re.compile(r"\.\.\.|…")
_NON_WORD: Final = re.compile(r"[\W_]+")
_MIN_QUOTE_CHARS: Final = 12
REJECT_CONFIDENCE: Final = "confidence outside [0, 1]"
REJECT_EVIDENCE: Final = "evidence quote not found in the report"
_PLACEHOLDER: Final = re.compile(r"\{\{(\w+)\}\}")
_CANDIDATE_SUMMARY_CHARS: Final = 200
REJECT_NOT_CANDIDATE: Final = "technique not among the behaviour's candidates"


class StructuredChat(Protocol):
    """What the extractor needs from an LLM client (``OllamaClient`` satisfies it)."""

    def chat_structured[T: BaseModel](
        self,
        model: str,
        messages: list[ChatMessage],
        schema: type[T],
        options: GenerationOptions | None = None,
    ) -> StructuredResult[T]:
        """Return a validated structured answer."""
        ...


class CandidateSource(Protocol):
    """What the extractor needs from a retriever (``AttackRetriever`` satisfies it)."""

    def candidates_many(self, texts: Sequence[str], k: int) -> list[list[Technique]]:
        """Return candidate techniques for each text."""
        ...


@dataclass(frozen=True, slots=True)
class ExtractedTTP:
    """A validated TTP with provenance.

    Attributes:
        ttp: The merged observation.
        chunks: Indices of the chunks it was found in.
        replaced_ids: Revoked IDs the model used that were mapped to ``ttp.technique_id``.
        from_hint: Whether the model's own guess (not retrieval) supplied the candidate
            in at least one observation.
    """

    ttp: TTP
    chunks: tuple[int, ...]
    replaced_ids: tuple[str, ...] = ()
    from_hint: bool = False


@dataclass(frozen=True, slots=True)
class RejectedTTP:
    """Something the model reported that failed validation.

    Attributes:
        chunk: Index of the chunk.
        technique_id: The ID involved (the hint for a rejected behaviour), possibly empty.
        reason: Why it was rejected.
    """

    chunk: int
    technique_id: str
    reason: str


@dataclass(frozen=True, slots=True)
class ExtractionResult:
    """Everything the extractor produced for one report.

    Attributes:
        ttps: Deduplicated, validated TTPs sorted by technique ID.
        rejected: Behaviours and mappings that failed validation, in chunk order.
        chunks: Number of chunks processed.
        behaviours: Behaviours that passed the evidence check.
        llm_calls: Number of chat calls made.
        cached_calls: How many of those were served from the response cache.
    """

    ttps: tuple[ExtractedTTP, ...]
    rejected: tuple[RejectedTTP, ...]
    chunks: int
    behaviours: int
    llm_calls: int
    cached_calls: int

    @property
    def technique_ids(self) -> frozenset[str]:
        """The extracted technique IDs."""
        return frozenset(e.ttp.technique_id for e in self.ttps)


@dataclass(frozen=True, slots=True)
class ExtractorConfig:
    """Extractor settings.

    Attributes:
        model: Chat model tag.
        candidates_k: Candidate techniques retrieved per behaviour.
        options: Sampling options (temperature 0 for evaluation).
    """

    model: str
    candidates_k: int = 10
    options: GenerationOptions = field(default_factory=GenerationOptions)


@dataclass(frozen=True, slots=True)
class Behaviour:
    """A grounded behaviour with the candidates offered for it in step 2.

    Attributes:
        raw: The behaviour as the model listed it.
        candidates: Retrieved techniques, plus the model's hint when it was valid and
            not retrieved.
        hint_id: The hint's current ID when it was added to the candidates.
    """

    raw: RawBehaviour
    candidates: tuple[Technique, ...]
    hint_id: str | None = None


@dataclass(frozen=True, slots=True)
class _Accepted:
    ttp: TTP
    chunk: int
    replaced: str | None
    from_hint: bool


@dataclass
class _Tally:
    accepted: list[_Accepted] = field(default_factory=list)
    rejected: list[RejectedTTP] = field(default_factory=list)
    behaviours: int = 0
    calls: int = 0
    cached: int = 0


def load_prompt(name: str) -> str:
    """Read a prompt template shipped in ``forge/extract/prompts``."""
    return (_PROMPTS / name).read_text(encoding="utf-8")


def fill(template: str, **values: str) -> str:
    """Replace ``{{name}}`` placeholders in one pass.

    Inserted values are never scanned again, so report text that contains ``{{...}}``
    cannot expand another placeholder.

    Raises:
        KeyError: If the template names a placeholder that has no value.

    Example:
        >>> fill("{{a}} and {{b}}", a="{{b}}", b="x")
        '{{b}} and x'
    """
    return _PLACEHOLDER.sub(lambda m: values[m.group(1)], template)


def behaviour_messages(chunk_text: str) -> list[ChatMessage]:
    """Messages for step 1 (list behaviours) for one chunk.

    Example:
        >>> [m.role for m in behaviour_messages("Actors ran whoami.")]
        ['system', 'user']
    """
    return [
        ChatMessage(role="system", content=load_prompt("behaviours_system.md")),
        ChatMessage(role="user", content=fill(load_prompt("behaviours_user.md"), chunk=chunk_text)),
    ]


def mapping_messages(item: Behaviour) -> list[ChatMessage]:
    """Messages for step 2: one behaviour, its evidence and its candidates."""
    candidates = "\n".join(
        f"- {t.id} {t.name} ({', '.join(t.tactics)}): {_summary(t)}" for t in item.candidates
    )
    user = fill(
        load_prompt("mapping_user.md"),
        behaviour=item.raw.behaviour,
        evidence=item.raw.evidence_quote,
        candidates=candidates,
    )
    return [
        ChatMessage(role="system", content=load_prompt("mapping_system.md")),
        ChatMessage(role="user", content=user),
    ]


def _summary(technique: Technique) -> str:
    """The first sentence of a technique's description, capped in length."""
    first = technique.description.split(". ", 1)[0].strip().rstrip(".")
    return first[:_CANDIDATE_SUMMARY_CHARS]


def quote_in_text(quote: str, text: str) -> bool:
    """Whether ``quote`` occurs in ``text``, ignoring case, punctuation and spacing.

    An ellipsis in the quote splits it into parts that must each occur, in order. Very
    short quotes (under 12 letters and digits) never count as evidence.

    Example:
        >>> quote_in_text("ran **whoami** /all", "The actors ran whoami /all, then left.")
        True
        >>> quote_in_text("ran mimikatz", "The actors ran whoami /all.")
        False
    """
    haystack = _squash(text)
    position = 0
    parts = [p for p in (_squash(p) for p in _ELLIPSIS.split(quote)) if p]
    if sum(len(p) for p in parts) < _MIN_QUOTE_CHARS:
        return False
    for part in parts:
        found = haystack.find(part, position)
        if found < 0:
            return False
        position = found + len(part)
    return True


def _squash(text: str) -> str:
    return _NON_WORD.sub("", text.lower())


class TTPExtractor:
    """Extracts validated TTPs from report chunks."""

    def __init__(
        self,
        llm: StructuredChat,
        retriever: CandidateSource,
        catalog: AttackCatalog,
        config: ExtractorConfig,
    ) -> None:
        """Create an extractor.

        Args:
            llm: Chat client with structured output.
            retriever: Candidate technique source.
            catalog: The ATT&CK release used for validation.
            config: Model and retrieval settings.
        """
        self._llm = llm
        self._retriever = retriever
        self._catalog = catalog
        self._config = config

    def extract(self, chunks: Sequence[Chunk]) -> ExtractionResult:
        """Run both extraction steps over all chunks of one report.

        Raises:
            LLMError: If a model call fails (connection, HTTP or schema errors are not
                swallowed: a partial extraction would silently skew evaluation).
        """
        tally = _Tally()
        for chunk in chunks:
            for item in self._behaviours(chunk, tally):
                self._map(chunk, item, tally)
        logger.info(
            "Extraction finished",
            extra={
                "chunks": len(chunks),
                "behaviours": tally.behaviours,
                "accepted": len(tally.accepted),
                "rejected": len(tally.rejected),
            },
        )
        return ExtractionResult(
            ttps=tuple(merge_duplicates(tally.accepted)),
            rejected=tuple(tally.rejected),
            chunks=len(chunks),
            behaviours=tally.behaviours,
            llm_calls=tally.calls,
            cached_calls=tally.cached,
        )

    def _chat[T: BaseModel](self, messages: list[ChatMessage], schema: type[T], tally: _Tally) -> T:
        result = self._llm.chat_structured(
            self._config.model, messages, schema, self._config.options
        )
        tally.calls += 1
        tally.cached += int(result.cached)
        return result.value

    def _behaviours(self, chunk: Chunk, tally: _Tally) -> list[Behaviour]:
        answer = self._chat(behaviour_messages(chunk.text), BehaviourAnswer, tally)
        grounded: list[RawBehaviour] = []
        for raw in answer.behaviours:
            if quote_in_text(raw.evidence_quote, chunk.text):
                grounded.append(raw)
            else:
                rejection = RejectedTTP(chunk.index, raw.technique_hint, REJECT_EVIDENCE)
                tally.rejected.append(rejection)
        tally.behaviours += len(grounded)
        if not grounded:
            return []
        queries = [f"{b.behaviour} {b.evidence_quote}" for b in grounded]
        retrieved = self._retriever.candidates_many(queries, self._config.candidates_k)
        return [self._with_hint(b, c) for b, c in zip(grounded, retrieved, strict=True)]

    def _with_hint(self, raw: RawBehaviour, retrieved: list[Technique]) -> Behaviour:
        hint = self._catalog.resolve(raw.technique_hint.strip().upper())
        if hint is None or not hint.active or hint.id in {t.id for t in retrieved}:
            return Behaviour(raw=raw, candidates=tuple(retrieved))
        return Behaviour(raw=raw, candidates=(*retrieved, hint), hint_id=hint.id)

    def _map(self, chunk: Chunk, item: Behaviour, tally: _Tally) -> None:
        answer = self._chat(mapping_messages(item), MappingAnswer, tally)
        for mapping in answer.techniques:
            outcome = self._accept(mapping, chunk, item)
            if isinstance(outcome, _Accepted):
                tally.accepted.append(outcome)
            else:
                tally.rejected.append(outcome)

    def _accept(
        self, mapping: RawMapping, chunk: Chunk, item: Behaviour
    ) -> "_Accepted | RejectedTTP":
        check = check_technique(self._catalog, mapping.technique_id, mapping.tactic)
        if check.technique is None or check.tactic is None:
            return RejectedTTP(chunk.index, mapping.technique_id, str(check.rejection))
        technique = check.technique
        if technique.id not in {t.id for t in item.candidates}:
            return RejectedTTP(chunk.index, mapping.technique_id, REJECT_NOT_CANDIDATE)
        if not 0.0 <= mapping.confidence <= 1.0:
            return RejectedTTP(chunk.index, mapping.technique_id, REJECT_CONFIDENCE)
        raw = item.raw
        ttp = TTP(
            technique_id=technique.id,
            technique_name=technique.name,
            tactic=check.tactic,
            description=raw.behaviour,
            platform=raw.platform,
            suggested_logsource=raw.suggested_logsource,
            observables=raw.observables,
            evidence_quote=raw.evidence_quote,
            confidence=mapping.confidence,
        )
        return _Accepted(ttp, chunk.index, check.replaced, technique.id == item.hint_id)


def merge_duplicates(accepted: Iterable[_Accepted]) -> list[ExtractedTTP]:
    """Merge observations of the same technique across behaviours and chunks.

    The highest-confidence observation supplies the description, quote and log source
    (the first one wins a tie); observables are unioned, without duplicates, up to
    :data:`MAX_OBSERVABLES`.
    """
    groups: dict[str, list[_Accepted]] = {}
    for item in accepted:
        groups.setdefault(item.ttp.technique_id, []).append(item)
    merged: list[ExtractedTTP] = []
    for technique_id in sorted(groups):
        items = groups[technique_id]
        best = max(items, key=lambda a: a.ttp.confidence)
        observables = _union_observables(i.ttp.observables for i in items)
        merged.append(
            ExtractedTTP(
                ttp=best.ttp.model_copy(update={"observables": observables}),
                chunks=tuple(sorted({i.chunk for i in items})),
                replaced_ids=tuple(sorted({i.replaced for i in items if i.replaced})),
                from_hint=any(i.from_hint for i in items),
            )
        )
    return merged


def _union_observables(lists: Iterable[list[Observable]]) -> list[Observable]:
    seen: dict[tuple[str, str], Observable] = {}
    for observables in lists:
        for obs in observables:
            seen.setdefault((obs.type, obs.value.strip().lower()), obs)
    return list(seen.values())[:MAX_OBSERVABLES]
