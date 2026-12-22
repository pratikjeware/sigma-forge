"""Pruning blocking conditions: the pure function and its place after the repair loop."""

from collections.abc import Sequence
from pathlib import Path

import pytest

from forge.bench.detection import detection_outcome
from forge.execute.loader import EventStore
from forge.execute.split import Split, split_table
from forge.generate.draft import RuleDraft
from forge.generate.generator import AttemptKind, GeneratorConfig, RuleGenerator
from forge.generate.prune import prune, worth_keeping
from forge.score import ConditionHits, DatasetScorer, RuleTest, Score
from forge.validate.chain import RuleValidator
from tests.attack_factories import catalog as make_catalog
from tests.detection_factories import CANARY, timed_store
from tests.generation_factories import ScriptedChat, draft, ttp
from tests.rule_factories import dictionaries, validator

PROCESS = dictionaries().dictionaries[0]
Condition = tuple[str, str, str]
IMAGE: Condition = ("Image", "endswith", "\\whoami.exe")
GUESS: Condition = ("CommandLine", "contains", "/guessed")


def search(name: str, *conditions: Condition) -> dict[str, object]:
    return {
        "name": name,
        "conditions": [{"field": f, "modifiers": [m], "values": [v]} for f, m, v in conditions],
    }


def rule_draft(condition: str, *selections: dict[str, object]) -> RuleDraft:
    return RuleDraft.model_validate(draft(selections=list(selections)) | {"condition": condition})


def hits(*tp: int) -> list[ConditionHits]:
    return [ConditionHits("selection", "shown", n, 0) for n in tp]


@pytest.mark.parametrize("condition", ["img AND cli", "all of them", "all of img and all of c*"])
def test_prune_leaves_out_only_blocking_conditions(condition: str) -> None:
    before = rule_draft(condition, search("img", IMAGE), search("cli", GUESS))
    after = prune(before, hits(2, 0))
    assert after is not None
    # The emptied selection goes, and so does its name in the condition.
    assert after.condition == "img"
    assert after.selections == before.selections[:1]
    restored = {"selections": before.selections, "condition": before.condition}
    assert after.model_copy(update=restored) == before


@pytest.mark.parametrize(
    "condition",
    [
        "img or cli",
        "img and not cli",
        "1 of them",
        "img and (cli)",
        "img",
        "all of c*",
        "img and them",
    ],
)
def test_prune_needs_every_selection_to_be_required(condition: str) -> None:
    before = rule_draft(condition, search("img", IMAGE), search("cli", GUESS))
    assert prune(before, hits(2, 0)) is None


@pytest.mark.parametrize(
    ("conditions", "tp"),
    [
        ((IMAGE, GUESS), (2, 1)),  # nothing blocks
        ((IMAGE, GUESS), (0, 0)),  # nothing is left
        ((IMAGE, GUESS), ()),  # not tested, or the rule missed nothing
        ((IMAGE, ("EventID", "contains", "4688")), (2, 0)),  # the event itself is wrong
        ((("Details", "contains", "0x00000000"), IMAGE), (2, 0)),  # only a generic field stays
    ],
)
def test_prune_refuses(conditions: Sequence[Condition], tp: Sequence[int]) -> None:
    before = rule_draft("selection", search("selection", *conditions))
    assert prune(before, hits(*tp)) is None


def test_worth_keeping_needs_mostly_malicious_matches() -> None:
    assert not worth_keeping(None)
    assert not worth_keeping(Score.from_counts(malicious=2, benign=5, tp=0, fp=0))
    assert not worth_keeping(Score.from_counts(malicious=2, benign=5, tp=1, fp=2))
    assert worth_keeping(Score.from_counts(malicious=2, benign=5, tp=1, fp=1))


@pytest.fixture
def chain(tmp_path: Path) -> RuleValidator:
    return validator(tmp_path, make_catalog(tmp_path))


@pytest.fixture
def scorer(tmp_path: Path) -> DatasetScorer:
    store: EventStore = timed_store(tmp_path)
    split = split_table(store, "windows_sysmon")
    return DatasetScorer(store, "whoami", split, Split.DEV, PROCESS.allows)


def make(chain: RuleValidator, *answers: dict[str, object]) -> tuple[RuleGenerator, ScriptedChat]:
    chat = ScriptedChat(list(answers))
    return RuleGenerator(chat, chain, None, GeneratorConfig(model="m", examples_k=0)), chat


GUESSED = draft(selections=[search("selection", IMAGE, GUESS)])


def test_generator_prunes_after_a_stuck_repair(chain: RuleValidator, scorer: DatasetScorer) -> None:
    generator, chat = make(chain, GUESSED, GUESSED)
    result = generator.generate(ttp(), PROCESS, tester=scorer)
    # The repeated draft is pruned once, without a model call.
    kinds = [a.kind for a in result.attempts]
    assert kinds == [AttemptKind.FIRST, AttemptKind.DYNAMIC, AttemptKind.PRUNED]
    assert len(chat.calls) == len(result.answers) == 2
    assert result.repairs == 1
    assert result.final.kind is AttemptKind.PRUNED
    assert result.final.eval_count == 0
    assert result.final.test == RuleTest(Score.from_counts(2, 2, 2, 0))
    assert "/guessed" not in (result.rule_yaml or "")
    assert CANARY not in (result.rule_yaml or "")
    # Single-shot and static stages still show what the model wrote.
    assert result.static_final is result.attempts[0]
    outcome = detection_outcome("whoami", result, {})
    assert (outcome.attempts, outcome.final_attempt, outcome.pruned) == (2, 2, True)


def test_no_pruning_when_a_draft_meets_the_bar(chain: RuleValidator, scorer: DatasetScorer) -> None:
    generator, _ = make(chain, GUESSED, draft())
    result = generator.generate(ttp(), PROCESS, tester=scorer)
    assert [a.kind for a in result.attempts] == [AttemptKind.FIRST, AttemptKind.DYNAMIC]
    assert not detection_outcome("whoami", result, {}).pruned


def test_noisy_pruned_rule_is_not_kept(chain: RuleValidator) -> None:
    class Noisy:
        """Every rule misses; the pruned one matches mostly benign events."""

        def test(self, rule_yaml: str) -> RuleTest:
            """Score by whether the guessed condition is still there."""
            if "/guessed" in rule_yaml:
                return RuleTest(Score.from_counts(2, 9, 0, 0), conditions=tuple(hits(2, 0)))
            return RuleTest(Score.from_counts(2, 9, 2, 3))

    generator, _ = make(chain, GUESSED, GUESSED)
    result = generator.generate(ttp(), PROCESS, tester=Noisy())
    assert AttemptKind.PRUNED not in {a.kind for a in result.attempts}
    assert result.selected == 0
