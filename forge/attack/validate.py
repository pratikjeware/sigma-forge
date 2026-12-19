"""Validators for ATT&CK technique references produced by an LLM.

Each extracted TTP names a technique ID and a tactic. The checks, in order:

1. the ID is well formed (``T1234`` or ``T1234.001``);
2. the ID exists in the catalogue;
3. a revoked ID is replaced by the technique that revoked it (models trained on older
   releases still use IDs such as ``T1562.001``), and the replacement is recorded;
4. a deprecated technique (no replacement) is rejected;
5. the tactic, given as ID, short name or display name, is one of the technique's
   tactics (for a replaced ID, the old technique's tactics count too).
"""

from dataclasses import dataclass
from enum import StrEnum

from forge.attack.catalog import TECHNIQUE_ID, AttackCatalog, Technique


class Rejection(StrEnum):
    """Why a technique reference was rejected."""

    MALFORMED_ID = "malformed technique id"
    UNKNOWN_ID = "unknown technique id"
    DEPRECATED = "deprecated technique"
    UNKNOWN_TACTIC = "unknown tactic"
    TACTIC_MISMATCH = "tactic does not match technique"


@dataclass(frozen=True, slots=True)
class TechniqueCheck:
    """Outcome of :func:`check_technique`.

    Attributes:
        technique: The current technique when accepted, else ``None``.
        rejection: Why it was rejected, else ``None``.
        replaced: The original ID when a revoked ID was replaced, else ``None``.
        tactic: The matching tactic short name when accepted.
    """

    technique: Technique | None
    rejection: Rejection | None = None
    replaced: str | None = None
    tactic: str | None = None

    @property
    def accepted(self) -> bool:
        """Whether the reference passed every check."""
        return self.technique is not None


def check_technique(catalog: AttackCatalog, technique_id: str, tactic: str) -> TechniqueCheck:
    """Validate a technique ID and tactic against the catalogue.

    Args:
        catalog: The ATT&CK release to check against.
        technique_id: The ID as the model wrote it (surrounding spaces are ignored).
        tactic: The tactic as the model wrote it.

    Returns:
        The current technique and matching tactic, or the reason for rejection.

    Example:
        >>> from forge.attack.catalog import Tactic
        >>> c = AttackCatalog(
        ...     version="t",
        ...     tactics=[Tactic("TA0002", "execution", "Execution")],
        ...     techniques=[Technique("T1059", "Command", "", ("execution",), ())],
        ... )
        >>> check_technique(c, "T1059", "Execution").accepted
        True
        >>> check_technique(c, "T9999", "Execution").rejection
        <Rejection.UNKNOWN_ID: 'unknown technique id'>
    """
    tid = technique_id.strip().upper()
    found = _lookup(catalog, tid)
    if isinstance(found, Rejection):
        return TechniqueCheck(technique=None, rejection=found)
    original, current = found
    claimed = catalog.tactic_shortnames(tactic)
    if not claimed:
        return TechniqueCheck(technique=None, rejection=Rejection.UNKNOWN_TACTIC)
    allowed = set(current.tactics) | set(original.tactics)
    if not claimed & allowed:
        return TechniqueCheck(technique=None, rejection=Rejection.TACTIC_MISMATCH)
    # Report a tactic of the current technique: when only the revoked original's tactic
    # matched, the replacement's first tactic is the one that now applies.
    tactic_now = next((t for t in current.tactics if t in claimed), current.tactics[0])
    replaced = tid if current.id != tid else None
    return TechniqueCheck(technique=current, replaced=replaced, tactic=tactic_now)


def _lookup(catalog: AttackCatalog, tid: str) -> tuple[Technique, Technique] | Rejection:
    """The technique as named and its current replacement, or why it is unusable."""
    if not TECHNIQUE_ID.match(tid):
        return Rejection.MALFORMED_ID
    original = catalog.get(tid)
    current = catalog.resolve(tid)
    if original is None or current is None:
        return Rejection.UNKNOWN_ID
    if not current.active:
        return Rejection.DEPRECATED
    return original, current
