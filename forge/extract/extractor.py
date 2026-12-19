"""The TTP extractor node: chunk -> candidate techniques -> LLM (JSON schema) -> validated TTPs.

For every chunk of a report the extractor:

1. retrieves candidate techniques from the ATT&CK index (:mod:`forge.rag.attack_index`);
2. asks the model for an :class:`~forge.models.ExtractionAnswer` with Ollama's JSON-schema
   structured output, at temperature 0 so answers are cached and reproducible;
3. validates each reported behaviour: the ATT&CK checks in
   :mod:`forge.attack.validate`, a confidence in [0, 1], and an evidence quote that
   really occurs in the chunk (the main defence against hallucinated behaviours);
4. merges duplicates across chunks, keyed by the current technique ID.

Rejected behaviours are kept with their reason, so evaluation can show *why* recall is
lost instead of hiding it.
"""

import logging
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from importlib import resources
from typing import Final, Protocol

from forge.attack.catalog import AttackCatalog, Technique
from forge.attack.validate import check_technique
from forge.ingest.chunk import Chunk
from forge.llm.client import ChatMessage, GenerationOptions, StructuredResult
from forge.models import TTP, ExtractionAnswer, Observable, RawTTP

logger = logging.getLogger(__name__)

MAX_OBSERVABLES: Final = 20
_PROMPTS: Final = resources.files("forge.extract") / "prompts"
_ELLIPSIS: Final = re.compile(r"\.\.\.|…")
_NON_WORD: Final = re.compile(r"[\W_]+")
_MIN_QUOTE_CHARS: Final = 12
REJECT_CONFIDENCE: Final = "confidence outside [0, 1]"
REJECT_EVIDENCE: Final = "evidence quote not found in the report"


class StructuredChat(Protocol):
    """What the extractor needs from an LLM client (``OllamaClient`` satisfies it)."""

    def chat_structured[T: ExtractionAnswer](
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
        in_candidates: Whether the technique was among the retrieved candidates of at
            least one of those chunks.
    """

    ttp: TTP
    chunks: tuple[int, ...]
    replaced_ids: tuple[str, ...] = ()
    in_candidates: bool = True


@dataclass(frozen=True, slots=True)
class RejectedTTP:
    """A behaviour the model reported that failed validation.

    Attributes:
        chunk: Index of the chunk.
        technique_id: The ID as the model wrote it.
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
        rejected: Behaviours that failed validation, in chunk order.
        chunks: Number of chunks processed.
        llm_calls: Number of chat calls made.
        cached_calls: How many of those were served from the response cache.
    """

    ttps: tuple[ExtractedTTP, ...]
    rejected: tuple[RejectedTTP, ...]
    chunks: int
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
        candidates_k: Candidate techniques retrieved per chunk.
        options: Sampling options (temperature 0 for evaluation).
    """

    model: str
    candidates_k: int = 15
    options: GenerationOptions = field(default_factory=GenerationOptions)


@dataclass
class _Accepted:
    ttp: TTP
    chunk: int
    replaced: str | None
    in_candidates: bool


def load_prompt(name: str) -> str:
    """Read a prompt template shipped in ``forge/extract/prompts``."""
    return (_PROMPTS / name).read_text(encoding="utf-8")


def render_messages(chunk_text: str, candidates: Sequence[Technique]) -> list[ChatMessage]:
    """Build the chat messages for one chunk.

    The chunk is substituted last, so placeholder-like text inside a report can never
    be expanded.

    Example:
        >>> msgs = render_messages("Actors ran whoami.", [])
        >>> [m.role for m in msgs]
        ['system', 'user']
    """
    listing = "\n".join(f"- {t.id} {t.name} ({', '.join(t.tactics)})" for t in candidates)
    user = load_prompt("extract_ttps_user.md").replace("{{candidates}}", listing or "- (none)")
    user = user.replace("{{chunk}}", chunk_text)
    return [
        ChatMessage(role="system", content=load_prompt("extract_ttps_system.md")),
        ChatMessage(role="user", content=user),
    ]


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
    parts = [_squash(p) for p in _ELLIPSIS.split(quote)]
    parts = [p for p in parts if p]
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
        """Run extraction over all chunks of one report.

        Raises:
            LLMError: If a model call fails (connection, HTTP or schema errors are not
                swallowed: a partial extraction would silently skew evaluation).
        """
        if not chunks:
            return ExtractionResult(ttps=(), rejected=(), chunks=0, llm_calls=0, cached_calls=0)
        candidate_lists = self._retriever.candidates_many(
            [c.text for c in chunks], self._config.candidates_k
        )
        accepted: list[_Accepted] = []
        rejected: list[RejectedTTP] = []
        cached = 0
        for chunk, candidates in zip(chunks, candidate_lists, strict=True):
            result = self._llm.chat_structured(
                self._config.model,
                render_messages(chunk.text, candidates),
                ExtractionAnswer,
                self._config.options,
            )
            cached += int(result.cached)
            candidate_ids = {t.id for t in candidates}
            for raw in result.value.ttps:
                outcome = self._validate(raw, chunk, candidate_ids)
                if isinstance(outcome, _Accepted):
                    accepted.append(outcome)
                else:
                    rejected.append(outcome)
        logger.info(
            "Extraction finished",
            extra={"chunks": len(chunks), "accepted": len(accepted), "rejected": len(rejected)},
        )
        return ExtractionResult(
            ttps=tuple(merge_duplicates(accepted)),
            rejected=tuple(rejected),
            chunks=len(chunks),
            llm_calls=len(chunks),
            cached_calls=cached,
        )

    def _validate(
        self, raw: RawTTP, chunk: Chunk, candidate_ids: set[str]
    ) -> "_Accepted | RejectedTTP":
        check = check_technique(self._catalog, raw.technique_id, raw.tactic)
        if check.technique is None or check.tactic is None:
            reason = str(check.rejection)
            return RejectedTTP(chunk=chunk.index, technique_id=raw.technique_id, reason=reason)
        if not 0.0 <= raw.confidence <= 1.0:
            return RejectedTTP(chunk.index, raw.technique_id, REJECT_CONFIDENCE)
        if not quote_in_text(raw.evidence_quote, chunk.text):
            return RejectedTTP(chunk.index, raw.technique_id, REJECT_EVIDENCE)
        technique = check.technique
        ttp = TTP(
            technique_id=technique.id,
            technique_name=technique.name,
            tactic=check.tactic,
            description=raw.description,
            platform=raw.platform,
            suggested_logsource=raw.suggested_logsource,
            observables=raw.observables[:MAX_OBSERVABLES],
            evidence_quote=raw.evidence_quote,
            confidence=raw.confidence,
        )
        in_candidates = (
            technique.id in candidate_ids or raw.technique_id.strip().upper() in candidate_ids
        )
        return _Accepted(
            ttp=ttp, chunk=chunk.index, replaced=check.replaced, in_candidates=in_candidates
        )


def merge_duplicates(accepted: Iterable[_Accepted]) -> list[ExtractedTTP]:
    """Merge observations of the same technique across chunks.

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
                in_candidates=any(i.in_candidates for i in items),
            )
        )
    return merged


def _union_observables(lists: Iterable[list[Observable]]) -> list[Observable]:
    seen: dict[tuple[str, str], Observable] = {}
    for observables in lists:
        for obs in observables:
            seen.setdefault((obs.type, obs.value.strip().lower()), obs)
    return list(seen.values())[:MAX_OBSERVABLES]
