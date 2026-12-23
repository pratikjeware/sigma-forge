"""Event catalogues: the real event IDs and event names of a log source (ADR 0029).

Local models recall field names well enough to be corrected, but invent event
identities: Security event 4720 for a DSRM password change (it is 4794), or the Okta
event type ``user.mfa.factor_deactivated`` (it is ``user.mfa.factor.deactivate``). Such a
rule is valid and never fires. A catalogue (``field_dictionaries/events/<name>.yaml``,
named after its field dictionary) lists what the vendor documents:

* the generator prompt shows the entries closest to the behaviour
  (:meth:`EventCatalog.search`);
* the validator rejects a value outside a catalogue marked ``complete``.

The search is a small lexical ranking, not embeddings: entries are one line long, it
needs no model, and it is deterministic.

Example:
    >>> catalog = EventCatalog(
    ...     field="EventID",
    ...     sources=(),
    ...     events={"4624": "An account was successfully logged on.", "1102": "Log cleared."},
    ... )
    >>> catalog.search("the actor cleared the event log", 1)
    ['1102: Log cleared.']
"""

import difflib
import math
import re
from collections import Counter
from collections.abc import Mapping
from functools import cached_property
from typing import Annotated, Final

from pydantic import BaseModel, ConfigDict, Field

from forge.fields.sources import DictionarySource

STEM_CHARS: Final = 5
"""Words are compared by their first letters, so ``deactivated`` finds ``deactivate``."""

_WORD: Final = re.compile(r"[A-Z]?[a-z]+|[A-Z]+|\d+")
_SHORT_WORDS: Final = frozenset(
    {"a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has", "in", "into", "is"}
    | {"it", "its", "of", "on", "or", "that", "the", "this", "to", "was", "were", "which", "with"}
)


def _stems(text: str) -> set[str]:
    words = (w.lower() for w in _WORD.findall(text))
    return {w[:STEM_CHARS] for w in words if w not in _SHORT_WORDS}


class EventCatalog(BaseModel):
    """The documented events of one log source.

    Attributes:
        field: The field that holds the event identity, e.g. ``EventID``.
        sources: Where the list comes from.
        events: Event identity to the vendor's one-line summary (empty if the name says
            it all).
        complete: Whether the list is the vendor's full list, so that any other value is
            an error.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    field: Annotated[str, Field(min_length=1, max_length=200)]
    sources: tuple[DictionarySource, ...]
    events: Annotated[Mapping[str, str], Field(min_length=1)]
    complete: bool = False

    @cached_property
    def _index(self) -> dict[str, set[str]]:
        return {name: _stems(f"{name} {summary}") for name, summary in self.events.items()}

    @cached_property
    def _weights(self) -> dict[str, float]:
        counts = Counter(stem for stems in self._index.values() for stem in stems)
        return {stem: math.log(1 + len(self._index) / n) for stem, n in counts.items()}

    def search(self, text: str, k: int) -> list[str]:
        """Up to ``k`` entries sharing the most telling words with ``text``, best first.

        Entries that share no word are left out. Ties go to catalogue order.
        """
        wanted = _stems(text)
        scored = [
            (sum(self._weights[s] for s in stems & wanted) / math.sqrt(len(stems)), name)
            for name, stems in self._index.items()
            if stems & wanted
        ]
        best = sorted(scored, key=lambda pair: -pair[0])[:k]
        return [f"{name}: {self.events[name]}" if self.events[name] else name for _, name in best]

    def unknown(self, value: str) -> bool:
        """Whether no event of this log source can match a rule value.

        Args:
            value: The value as pySigma prints it; ``*`` at either end is a wildcard.
        """
        if not self.complete:
            return False
        part = value.strip("*").lower()
        if part == value.lower():
            return part not in self._lowered
        return not any(part in name for name in self._lowered)

    def closest(self, value: str) -> list[str]:
        """Up to three real events that look like ``value``."""
        return difflib.get_close_matches(value.strip("*"), self.events, n=3, cutoff=0.6)

    @cached_property
    def _lowered(self) -> frozenset[str]:
        return frozenset(name.lower() for name in self.events)
