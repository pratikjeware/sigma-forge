"""Leave out the conditions that dev tests show block a rule (ADR 0031).

Small models find the right program or API call, add a condition they guessed, and keep
it through every repair even when told that it matches nothing. This module does what a
rule learner does after growing a rule: it prunes. A pruned draft is the model's draft
with conditions left out; no field, value or modifier is added or changed.

Only a condition that matches **no** malicious dev event on its own is dropped: while it
is required, the rule cannot find the attack. A condition that does match attack events
stays, even when dropping it would raise dev F1, because on small data that search ends
in rules such as "any registry value set to 0". What is left must still describe a
behaviour, so nothing is pruned when:

* the rule's condition does not require every selection (``or``, ``not``, ``1 of``), so
  one that matches nothing does not block the rule;
* the blocking condition says which event is meant (``EventID``, ``eventName``,
  ``eventType``): without it the rule would be about something else;
* only fields that many unrelated events share (:data:`GENERIC_FIELDS`) would remain.
"""

import fnmatch
import re
from collections.abc import Sequence
from typing import Final

from forge.generate.draft import FieldCondition, RuleDraft
from forge.score import ConditionHits, Score
from forge.validate.logic import IDENTITY_FIELDS

GENERIC_FIELDS: Final = frozenset(
    {"EventID", "Details", "IntegrityLevel", "User", "outcome.result", "actor.type", "eventSource"}
)
"""Fields whose values say little on their own (a success, a zero, an administrator)."""

MIN_PRECISION: Final = 0.5
"""A pruned rule that matches more benign than malicious dev events is not kept."""

_TERM: Final = re.compile(
    r"(?:all\s+of\s+(?P<all>[a-z0-9_*]+)|(?P<name>[a-z][a-z0-9_]*))", re.IGNORECASE
)
_RESERVED: Final = frozenset({"and", "or", "not", "of", "them", "all", "any"})


def prune(draft: RuleDraft, hits: Sequence[ConditionHits]) -> RuleDraft | None:
    r"""The draft without its blocking conditions, or ``None`` if it cannot be pruned.

    Args:
        draft: A statically valid draft.
        hits: What each of its conditions matches alone on the dev split, in rule order
            (:attr:`forge.score.RuleTest.conditions`); empty for a rule that missed
            nothing.

    Example:
        >>> from forge.generate.draft import FieldCondition, Selection
        >>> image = FieldCondition(field="Image", modifiers=["endswith"], values=["\\sc.exe"])
        >>> guess = FieldCondition(field="CommandLine", modifiers=["contains"], values=["guess"])
        >>> draft = RuleDraft(
        ...     title="t",
        ...     description="d",
        ...     condition="selection",
        ...     falsepositives=[],
        ...     selections=[Selection(name="selection", conditions=[image, guess])],
        ...     level="low",
        ...     tags=[],
        ... )
        >>> hits = [
        ...     ConditionHits("selection", "Image", 6, 0),
        ...     ConditionHits("selection", "C", 0, 0),
        ... ]
        >>> [c.field for c in prune(draft, hits).selections[0].conditions]
        ['Image']
    """
    if not hits or not _requires_all(draft):
        return None
    remaining = iter(hits)
    selections = []
    dropped: list[FieldCondition] = []
    for selection in draft.selections:
        kept: list[FieldCondition] = []
        for condition in selection.conditions:
            (kept if next(remaining).tp else dropped).append(condition)
        if kept:
            selections.append(selection.model_copy(update={"conditions": kept}))
    fields = {c.field for s in selections for c in s.conditions}
    if not dropped or any(c.field in IDENTITY_FIELDS for c in dropped) or fields <= GENERIC_FIELDS:
        return None
    required = " and ".join(s.name for s in selections)
    return draft.model_copy(update={"selections": selections, "condition": required})


def worth_keeping(score: Score | None) -> bool:
    """Whether a pruned rule finds attack events and mostly those.

    Example:
        >>> worth_keeping(Score.from_counts(malicious=4, benign=100, tp=3, fp=3))
        True
        >>> worth_keeping(Score.from_counts(malicious=4, benign=100, tp=3, fp=43))
        False
    """
    return score is not None and score.precision is not None and score.precision >= MIN_PRECISION


def _requires_all(draft: RuleDraft) -> bool:
    """Whether the rule's condition is a conjunction of every selection.

    Only ``and``, selection names and ``all of <pattern>`` make one.
    """
    names = {selection.name for selection in draft.selections}
    required: set[str] = set()
    for part in re.split(r"\s+and\s+", draft.condition.strip(), flags=re.IGNORECASE):
        term = _TERM.fullmatch(part)
        if term is None or (term["name"] or "").lower() in _RESERVED:
            return False
        pattern = term["name"] or term["all"]
        required |= names if pattern.lower() == "them" else set(fnmatch.filter(names, pattern))
    return required == names
