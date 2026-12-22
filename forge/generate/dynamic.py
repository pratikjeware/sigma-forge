"""When a statically valid rule needs a dynamic repair, and what the model is told (M4).

After a rule passes static validation the generator tests it on the **dev** split of its
dataset (:class:`~forge.score.DatasetScorer`). The rule is sent back for repair when:

* it cannot run on the event store at all (an execution error);
* its dev recall is below ``min_recall`` (README: 0.8), the zero-hit case included; a
  dev split without malicious events (datasets with a single one) has no recall and
  never triggers this;
* it matches more than ``max_false_positives`` benign dev events.

The repair turn lists the problems with the counts, what each condition of the rule
matches on its own (so the model sees which one blocks the match, ADR 0028) and up to
five missed and five falsely matched events each, rendered as compact JSON of the
dictionary fields.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from importlib import resources
from typing import Final, Protocol

from forge.extract.extractor import fill
from forge.generate.draft import RuleDraft
from forge.llm.client import ChatMessage
from forge.score import ConditionHits, RuleTest, Score

_PROMPTS: Final = resources.files("forge.generate") / "prompts"
NONE_SHOWN: Final = "(none)"


class RuleTester(Protocol):
    """What the generator needs to test a rule (a dev-split ``DatasetScorer``)."""

    def test(self, rule_yaml: str) -> RuleTest:
        """Run and score a statically valid rule."""
        ...


@dataclass(frozen=True, slots=True)
class DynamicCriteria:
    """The bar a rule must clear on the dev split.

    Attributes:
        min_recall: Recall below this triggers a repair.
        max_false_positives: More benign matches than this trigger a repair.
    """

    min_recall: float = 0.8
    max_false_positives: int = 0

    def problems(self, test: RuleTest) -> list[str]:
        """The reasons ``test`` fails the bar, as sentences for the model (empty: passes).

        Example:
            >>> from forge.score import Score
            >>> DynamicCriteria().problems(RuleTest(Score.from_counts(4, 100, 1, 0)))
            ['Recall is 0.25 (at least 0.8 required): the rule missed 3 of 4 malicious events.']
        """
        if test.error is not None or test.score is None:
            return [f"The rule cannot run on the test event store: {test.error}"]
        score, found = test.score, []
        if score.recall is not None and score.recall < self.min_recall:
            found.append(
                f"Recall is {score.recall:.2f} (at least {self.min_recall} required): the "
                f"rule missed {score.fn} of {score.malicious} malicious events."
            )
        if score.fp > self.max_false_positives:
            found.append(
                f"The rule matched {score.fp} benign events (at most "
                f"{self.max_false_positives} allowed)."
            )
        return found


def _samples(events: Sequence[str]) -> str:
    return "\n".join(f"- {event}" for event in events) or NONE_SHOWN


def _conditions(hits: Sequence[ConditionHits], score: Score | None) -> str:
    if score is None or not hits:
        return NONE_SHOWN
    return "\n".join(
        f"- {h.selection}: `{h.condition}` matches {h.tp} of {score.malicious} malicious "
        f"and {h.fp} benign events"
        for h in hits
    )


def dynamic_repair_messages(
    first: list[ChatMessage], draft: RuleDraft, problems: Sequence[str], test: RuleTest
) -> list[ChatMessage]:
    """The conversation for a dynamic repair: first turn, the tested answer, its results.

    Args:
        first: The system and user messages of the first draft.
        draft: The statically valid draft that failed the dev test.
        problems: :meth:`DynamicCriteria.problems` for it.
        test: Its dev test result, with samples.

    Returns:
        The messages for the repair call.
    """
    score = test.score
    counts = f"TP={score.tp} FP={score.fp} FN={score.fn}" if score is not None else "not available"
    user = fill(
        (_PROMPTS / "dynamic_repair_user.md").read_text(encoding="utf-8"),
        problems="\n".join(f"- {p}" for p in problems),
        counts=counts,
        conditions=_conditions(test.conditions, score),
        fn_samples=_samples(test.fn_samples),
        fp_samples=_samples(test.fp_samples),
    )
    return [
        *first,
        ChatMessage(role="assistant", content=draft.model_dump_json()),
        ChatMessage(role="user", content=user),
    ]
