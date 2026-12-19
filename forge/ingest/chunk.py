"""Split report text into overlapping chunks of roughly ``max_tokens`` tokens.

Token counts are *estimated* as ``ceil(characters / 4)``, the usual rule of thumb for
English text with BPE tokenisers, instead of running a model-specific tokenizer: the
pipeline talks to several local models with different vocabularies, and the chunk size
only has to stay comfortably inside their context windows (see ADR 0012).

Chunks are packed from paragraphs (blank-line separated blocks, which keeps Markdown
headings and table rows together). A paragraph longer than a whole chunk is split at
sentence ends, and a sentence longer than a chunk is cut at whitespace. Consecutive
chunks share up to ``overlap_tokens`` of trailing paragraphs, so a behaviour described
across a chunk boundary is seen whole at least once.
"""

import math
import re
from dataclasses import dataclass
from typing import Final

from forge.ingest.errors import IngestError

CHARS_PER_TOKEN: Final = 4
_PARAGRAPH_BREAK: Final = re.compile(r"\n\s*\n")
_SENTENCE_END: Final = re.compile(r"(?<=[.!?])\s+")


@dataclass(frozen=True, slots=True)
class Chunk:
    """One piece of a report.

    Attributes:
        index: Position of the chunk in the report, from 0.
        text: The chunk text.
    """

    index: int
    text: str

    @property
    def estimated_tokens(self) -> int:
        """Estimated token count of :attr:`text`."""
        return estimate_tokens(self.text)


def estimate_tokens(text: str) -> int:
    """Estimate the number of tokens in ``text`` (4 characters per token, rounded up).

    Example:
        >>> estimate_tokens("abcdefghi")
        3
    """
    return math.ceil(len(text) / CHARS_PER_TOKEN)


def chunk_text(text: str, *, max_tokens: int = 1500, overlap_tokens: int = 150) -> list[Chunk]:
    r"""Split ``text`` into overlapping chunks.

    Args:
        text: Normalised report text.
        max_tokens: Upper bound on each chunk's estimated tokens.
        overlap_tokens: Maximum estimated tokens of trailing paragraphs repeated at the
            start of the next chunk; must be less than half of ``max_tokens``.

    Returns:
        The chunks in order; empty for blank text.

    Raises:
        IngestError: If the sizes are not positive or the overlap is too large.

    Example:
        >>> [c.text for c in chunk_text("aaaa\n\nbbbb\n\ncccc", max_tokens=2, overlap_tokens=0)]
        ['aaaa', 'bbbb', 'cccc']
    """
    if max_tokens <= 0 or overlap_tokens < 0 or overlap_tokens * 2 >= max_tokens:
        msg = (
            f"Invalid chunk sizes max_tokens={max_tokens}, overlap_tokens={overlap_tokens}: "
            "need max_tokens > 0 and 0 <= overlap_tokens < max_tokens / 2"
        )
        raise IngestError(msg)
    units = _units(text, max_tokens * CHARS_PER_TOKEN)
    return [
        Chunk(index=i, text=body) for i, body in enumerate(_pack(units, max_tokens, overlap_tokens))
    ]


def _units(text: str, max_chars: int) -> list[str]:
    """Paragraphs, each no longer than ``max_chars``."""
    units: list[str] = []
    for paragraph in _PARAGRAPH_BREAK.split(text):
        stripped = paragraph.strip()
        if not stripped:
            continue
        if len(stripped) <= max_chars:
            units.append(stripped)
        else:
            units.extend(_split_long(stripped, max_chars))
    return units


def _split_long(paragraph: str, max_chars: int) -> list[str]:
    pieces: list[str] = []
    current = ""
    for sentence in _SENTENCE_END.split(paragraph):
        for part in _hard_wrap(sentence, max_chars):
            candidate = f"{current} {part}" if current else part
            if len(candidate) <= max_chars:
                current = candidate
            else:
                pieces.append(current)
                current = part
    if current:
        pieces.append(current)
    return pieces


def _hard_wrap(sentence: str, max_chars: int) -> list[str]:
    """Cut a sentence longer than ``max_chars`` at whitespace (or anywhere, if it has none)."""
    parts: list[str] = []
    rest = sentence
    while len(rest) > max_chars:
        cut = rest.rfind(" ", 0, max_chars + 1)
        cut = cut if cut > 0 else max_chars
        parts.append(rest[:cut].strip())
        rest = rest[cut:].strip()
    if rest:
        parts.append(rest)
    return parts


def _pack(units: list[str], max_tokens: int, overlap_tokens: int) -> list[str]:
    chunks: list[str] = []
    current: list[str] = []
    for unit in units:
        if current and _size([*current, unit]) > max_tokens:
            chunks.append("\n\n".join(current))
            current = _overlap(current, overlap_tokens)
            while current and _size([*current, unit]) > max_tokens:
                current.pop(0)
        current.append(unit)
    if current:
        chunks.append("\n\n".join(current))
    return chunks


def _overlap(units: list[str], overlap_tokens: int) -> list[str]:
    """The longest suffix of ``units`` whose estimated size fits in ``overlap_tokens``."""
    tail: list[str] = []
    for unit in reversed(units):
        if _size([unit, *tail]) > overlap_tokens:
            break
        tail.insert(0, unit)
    return tail


def _size(units: list[str]) -> int:
    return estimate_tokens("\n\n".join(units))
