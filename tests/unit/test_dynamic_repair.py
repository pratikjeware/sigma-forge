import datetime
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from forge.attack.catalog import AttackCatalog
from forge.execute.loader import EventStore
from forge.execute.split import Split, split_table
from forge.generate.draft import RuleDraft, RuleMetadata
from forge.generate.dynamic import NONE_SHOWN, DynamicCriteria, dynamic_repair_messages
from forge.generate.generator import (
    Attempt,
    AttemptKind,
    GeneratorConfig,
    RuleGenerator,
    dev_quality,
    select_final,
)
from forge.llm.client import ChatMessage, LLMError
from forge.score import DatasetScorer, RuleTest, Score
from forge.validate.chain import RuleValidator
from tests.attack_factories import catalog as make_catalog
from tests.detection_factories import CANARY, timed_store
from tests.generation_factories import ScriptedChat, draft, ttp
from tests.rule_factories import dictionaries, validator

PROCESS = dictionaries().dictionaries[0]
STAMP = RuleMetadata(id=uuid.UUID(int=9, version=4), date=datetime.date(2026, 1, 2), author="T")


def selection(*conditions: tuple[str, str, str]) -> list[dict[str, object]]:
    return [
        {
            "name": "selection",
            "conditions": [{"field": f, "modifiers": [m], "values": [v]} for f, m, v in conditions],
        }
    ]


GOOD = draft()
NARROW = draft(selections=selection(("CommandLine", "contains", "/fo list")))
BROAD = draft(selections=selection(("Image", "endswith", ".exe")))
ZERO_HIT = draft(selections=selection(("Image", "endswith", "\\none.exe")))
UNKNOWN_FIELD = draft(field_name="CommandLineX")


@dataclass
class FakeTester:
    """Returns scripted test results and records the rules it saw."""

    results: list[RuleTest]
    rules: list[str] = field(default_factory=list)

    def test(self, rule_yaml: str) -> RuleTest:
        """Record the rule and return the next scripted result."""
        self.rules.append(rule_yaml)
        return self.results.pop(0)


@pytest.fixture
def chain(tmp_path: Path) -> RuleValidator:
    attack: AttackCatalog = make_catalog(tmp_path)
    return validator(tmp_path, attack)


@pytest.fixture
def store(tmp_path: Path) -> EventStore:
    return timed_store(tmp_path)


def make(
    chain: RuleValidator,
    answers: list[dict[str, object] | LLMError],
    *,
    max_repairs: int = 3,
    max_dynamic_repairs: int = 3,
) -> tuple[RuleGenerator, ScriptedChat]:
    chat = ScriptedChat(answers)
    settings = GeneratorConfig(
        model="m",
        examples_k=0,
        max_repairs=max_repairs,
        max_dynamic_repairs=max_dynamic_repairs,
    )
    return RuleGenerator(chat, chain, None, settings, lambda: STAMP), chat


def dev_scorer(store: EventStore) -> DatasetScorer:
    return DatasetScorer(
        store, "whoami", split_table(store, "windows_sysmon"), Split.DEV, PROCESS.allows
    )


def all_text(calls: list[list[ChatMessage]]) -> str:
    return "\n".join(m.content for call in calls for m in call)


def test_rule_passing_dev_needs_no_dynamic_repair(chain: RuleValidator, store: EventStore) -> None:
    generator, chat = make(chain, [GOOD])
    result = generator.generate(ttp(), PROCESS, tester=dev_scorer(store))
    assert len(chat.calls) == 1
    assert result.final.test is not None
    assert result.final.test.score == Score.from_counts(malicious=2, benign=2, tp=2, fp=0)
    assert result.dynamic_repairs == 0
    assert result.rule_yaml is not None


def test_dynamic_repair_sends_dev_samples_and_never_held_out_events(
    chain: RuleValidator, store: EventStore
) -> None:
    generator, chat = make(chain, [NARROW, BROAD, GOOD])
    result = generator.generate(ttp(), PROCESS, tester=dev_scorer(store))
    assert [a.kind for a in result.attempts] == [
        AttemptKind.FIRST,
        AttemptKind.DYNAMIC,
        AttemptKind.DYNAMIC,
    ]
    assert result.selected == 2
    assert result.dynamic_repairs == 2
    first_repair = chat.calls[1][-1].content
    assert "Recall is 0.50 (at least 0.8 required)" in first_repair
    assert '"CommandLine": "whoami /priv"' in first_repair
    second_repair = chat.calls[2][-1].content
    assert "matched 2 benign events (at most 0 allowed)" in second_repair
    assert "notepad.exe early.txt" in second_repair
    # The held-out half (marked with the canary) never reaches the model.
    assert CANARY not in all_text(chat.calls)


def test_dynamic_repair_names_the_blocking_condition(
    chain: RuleValidator, store: EventStore
) -> None:
    guessed = draft(
        selections=selection(
            ("Image", "endswith", "\\whoami.exe"), ("CommandLine", "contains", "/guessed")
        )
    )
    generator, chat = make(chain, [guessed, GOOD])
    result = generator.generate(ttp(), PROCESS, tester=dev_scorer(store))
    repair = chat.calls[1][-1].content
    # Counts are of the dev half only: two of the dataset's four malicious events.
    assert '`Image|endswith: "\\\\whoami.exe"` matches 2 of 2 malicious and 0 benign' in repair
    assert '`CommandLine|contains: "/guessed"` matches 0 of 2 malicious and 0 benign' in repair
    assert result.selected == 1


def test_report_sentence_in_command_line_gets_static_repair(chain: RuleValidator) -> None:
    copied = draft(selections=selection(("CommandLine", "contains", "The actor ran whoami")))
    generator, chat = make(chain, [copied, GOOD])
    result = generator.generate(ttp(), PROCESS)
    assert [f.code for f in result.attempts[0].findings] == ["logic.report-text"]
    assert "is a phrase of the report" in chat.calls[1][-1].content
    assert result.passed


def test_worse_repair_is_not_kept(chain: RuleValidator, store: EventStore) -> None:
    generator, _ = make(chain, [NARROW, ZERO_HIT, ZERO_HIT])
    result = generator.generate(ttp(), PROCESS, tester=dev_scorer(store))
    assert len(result.attempts) == 3  # the repeated ZERO_HIT ends the loop
    assert result.selected == 0
    assert result.final.draft is not None
    assert result.final.draft.selections[0].conditions[0].values == ["/fo list"]


def test_dynamic_repair_that_breaks_validation_gets_static_repair(
    chain: RuleValidator, store: EventStore
) -> None:
    generator, chat = make(chain, [NARROW, UNKNOWN_FIELD, GOOD])
    result = generator.generate(ttp(), PROCESS, tester=dev_scorer(store))
    assert [a.kind for a in result.attempts] == [
        AttemptKind.FIRST,
        AttemptKind.DYNAMIC,
        AttemptKind.STATIC,
    ]
    assert result.attempts[1].test is None
    assert "CommandLineX" in chat.calls[2][-1].content
    assert result.selected == 2
    assert result.static_final is result.attempts[0]


def test_budgets_are_respected(chain: RuleValidator, store: EventStore) -> None:
    generator, chat = make(chain, [NARROW] * 5, max_dynamic_repairs=1)
    result = generator.generate(ttp(), PROCESS, tester=dev_scorer(store))
    assert len(chat.calls) == 2
    assert result.dynamic_repairs == 1
    generator, chat = make(chain, [UNKNOWN_FIELD] * 5, max_repairs=1)
    result = generator.generate(ttp(), PROCESS, tester=dev_scorer(store))
    assert len(chat.calls) == 2
    assert not result.passed
    assert result.rule_yaml is None


def test_execution_error_triggers_repair(chain: RuleValidator) -> None:
    tester = FakeTester(
        [RuleTest(score=None, error="no table"), RuleTest(Score.from_counts(1, 5, 1, 0))]
    )
    generator, chat = make(chain, [GOOD, GOOD])
    result = generator.generate(ttp(), PROCESS, tester=tester)
    assert "cannot run on the test event store: no table" in chat.calls[1][-1].content
    assert result.selected == 1
    assert len(tester.rules) == 2


def test_dev_split_without_positives_only_repairs_false_positives(chain: RuleValidator) -> None:
    clean = RuleTest(Score.from_counts(malicious=0, benign=5, tp=0, fp=0))
    generator, chat = make(chain, [GOOD])
    assert generator.generate(ttp(), PROCESS, tester=FakeTester([clean])).dynamic_repairs == 0
    noisy = RuleTest(Score.from_counts(malicious=0, benign=5, tp=0, fp=1))
    generator, chat = make(chain, [GOOD, GOOD])
    result = generator.generate(ttp(), PROCESS, tester=FakeTester([noisy, clean]))
    assert result.dynamic_repairs == 1
    assert result.selected == 1
    assert len(chat.calls) == 2


def test_criteria_messages() -> None:
    criteria = DynamicCriteria(min_recall=0.5, max_false_positives=2)
    assert criteria.problems(RuleTest(Score.from_counts(4, 10, 2, 2))) == []
    assert len(criteria.problems(RuleTest(Score.from_counts(4, 10, 1, 3)))) == 2


def test_dynamic_messages_without_samples_or_score() -> None:
    first = [ChatMessage(role="system", content="s"), ChatMessage(role="user", content="u")]
    messages = dynamic_repair_messages(
        first, RuleDraft.model_validate(GOOD), ["p"], RuleTest(None, error="e")
    )
    assert [m.role for m in messages] == ["system", "user", "assistant", "user"]
    assert "Test results: not available." in messages[-1].content
    assert messages[-1].content.count(NONE_SHOWN) == 3


def test_selection_rules() -> None:
    untested = Attempt(None, "r", ())
    assert dev_quality(untested) == -1.0
    perfect_empty = Attempt(None, "r", (), test=RuleTest(Score.from_counts(0, 5, 0, 0)))
    assert dev_quality(perfect_empty) == 1.0
    half = Attempt(None, "r", (), test=RuleTest(Score.from_counts(2, 5, 1, 0)))
    tie = Attempt(None, "r", (), test=RuleTest(Score.from_counts(2, 5, 1, 0)))
    assert select_final([half, tie]) == 0
    assert select_final([half, perfect_empty]) == 1
    assert select_final([untested, untested]) == 1
