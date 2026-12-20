"""Set-based precision, recall and F1 for technique extraction.

Two matching levels are reported (definitions in ``docs/evaluation.md``):

* **technique level** (primary, the M2 acceptance metric): IDs are compared after
  mapping sub-techniques to their parent, so ``T1059.001`` matches ``T1059`` and
  ``T1059.003``;
* **exact level**: IDs must match exactly, sub-technique included.

Micro-averaged scores sum true positives, false positives and false negatives over all
reports; macro-averaged F1 is the mean of per-report F1.
"""

from collections.abc import Iterable, Set
from dataclasses import dataclass

from forge.attack.catalog import parent_of


@dataclass(frozen=True, slots=True)
class Counts:
    """True positives, false positives and false negatives.

    Example:
        >>> c = Counts(tp=3, fp=1, fn=2)
        >>> round(c.precision, 2), round(c.recall, 2), round(c.f1, 3)
        (0.75, 0.6, 0.667)
    """

    tp: int
    fp: int
    fn: int

    @property
    def precision(self) -> float:
        """``tp / (tp + fp)``, or 0 when nothing was predicted."""
        predicted = self.tp + self.fp
        return self.tp / predicted if predicted else 0.0

    @property
    def recall(self) -> float:
        """``tp / (tp + fn)``, or 0 when the gold set is empty."""
        relevant = self.tp + self.fn
        return self.tp / relevant if relevant else 0.0

    @property
    def f1(self) -> float:
        """Harmonic mean of precision and recall, or 0 when both are 0."""
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0

    def __add__(self, other: "Counts") -> "Counts":
        """Sum counts (used for micro-averaging)."""
        return Counts(self.tp + other.tp, self.fp + other.fp, self.fn + other.fn)


def compare(predicted: Set[str], gold: Set[str]) -> Counts:
    """Count matches between two ID sets.

    Example:
        >>> compare({"T1", "T2"}, {"T2", "T3"})
        Counts(tp=1, fp=1, fn=1)
    """
    return Counts(tp=len(predicted & gold), fp=len(predicted - gold), fn=len(gold - predicted))


def parents(ids: Iterable[str]) -> frozenset[str]:
    """Map technique IDs to their parent techniques.

    Example:
        >>> sorted(parents({"T1059.001", "T1059.003", "T1003"}))
        ['T1003', 'T1059']
    """
    return frozenset(parent_of(i) for i in ids)


def micro(counts: Iterable[Counts]) -> Counts:
    """Sum counts over reports."""
    total = Counts(0, 0, 0)
    for c in counts:
        total += c
    return total


def macro_f1(counts: Iterable[Counts]) -> float:
    """Mean of per-report F1 (0 for no reports).

    Example:
        >>> macro_f1([Counts(1, 0, 0), Counts(0, 1, 1)])
        0.5
    """
    values = [c.f1 for c in counts]
    return sum(values) / len(values) if values else 0.0
