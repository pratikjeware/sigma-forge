import datetime
import json
import uuid
from collections.abc import Collection, Mapping
from pathlib import Path

import pytest

from forge.attack.catalog import AttackCatalog
from forge.generate.draft import RuleMetadata
from forge.generate.generator import (
    FAILURE_ABORTED,
    FAILURE_SCHEMA,
    NO_EXAMPLES,
    GeneratorConfig,
    RuleGenerator,
    generation_messages,
)
from forge.llm.client import LLMConnectionError, LLMError, LLMGenerationAbortedError, LLMSchemaError
from forge.rag.sigma_index import SigmaRuleDoc
from forge.validate.chain import RuleValidator
from tests.attack_factories import catalog as make_catalog
from tests.generation_factories import ScriptedChat, draft, ttp
from tests.rule_factories import dictionaries, validator

PROCESS = dictionaries().dictionaries[0]
STAMP = RuleMetadata(id=uuid.UUID(int=9, version=4), date=datetime.date(2026, 1, 2), author="T")
EXAMPLE = SigmaRuleDoc(
    id="ex-1",
    path="windows/x.yml",
    logsource=("windows", "process_creation", None),
    document="doc",
    example="title: Example\ndetection: {}\n",
)


class FakeExamples:
    """Returns one fixed example and records each query."""

    def __init__(self) -> None:
        """Start with no recorded calls."""
        self.calls: list[tuple[str, Mapping[str, object], int, Collection[str]]] = []

    def examples(
        self,
        text: str,
        logsource: Mapping[str, object],
        k: int,
        exclude_ids: Collection[str] = (),
    ) -> list[SigmaRuleDoc]:
        """Record the query and return the example."""
        self.calls.append((text, logsource, k, exclude_ids))
        return [EXAMPLE]


@pytest.fixture
def chain(tmp_path: Path) -> RuleValidator:
    attack: AttackCatalog = make_catalog(tmp_path)
    return validator(tmp_path, attack)


def make(
    chain: RuleValidator,
    answers: list[dict[str, object] | LLMError],
    examples: FakeExamples | None = None,
    *,
    examples_k: int = 3,
    max_repairs: int = 3,
) -> tuple[RuleGenerator, ScriptedChat]:
    chat = ScriptedChat(answers)
    config = GeneratorConfig(model="m", examples_k=examples_k, max_repairs=max_repairs)
    return RuleGenerator(chat, chain, examples, config, lambda: STAMP), chat


def test_first_draft_passes(chain: RuleValidator) -> None:
    examples = FakeExamples()
    generator, chat = make(chain, [draft()], examples)
    result = generator.generate(ttp(), PROCESS, exclude_ids=["ref-1"])
    assert result.passed
    assert result.passed_first
    assert result.repairs == 0
    assert result.example_ids == ("ex-1",)
    assert result.rule_yaml is not None
    assert str(STAMP.id) in result.rule_yaml
    assert examples.calls[0][1:] == (
        {"product": "windows", "category": "process_creation"},
        3,
        ["ref-1"],
    )
    user = chat.calls[0][1].content
    assert "Allowed fields: Image, CommandLine" in user
    assert "Required tags: attack.discovery, attack.t1033" in user
    assert "title: Example" in user


def test_repair_fixes_unknown_field(chain: RuleValidator) -> None:
    generator, chat = make(chain, [draft(field_name="CmdLine"), draft()])
    result = generator.generate(ttp(), PROCESS)
    assert result.passed
    assert not result.passed_first
    assert result.repairs == 1
    assert [f.code for f in result.attempts[0].findings] == ["fields.unknown"]
    repair = chat.calls[1]
    assert [m.role for m in repair] == ["system", "user", "assistant", "user"]
    assert json.loads(repair[2].content)["selections"][0]["conditions"][1]["field"] == "CmdLine"
    assert "`CmdLine` does not exist" in repair[3].content


def test_gives_up_after_max_repairs(chain: RuleValidator) -> None:
    bad: list[dict[str, object] | LLMError] = [
        draft(field_name=name) for name in ("CmdLine", "Cmd", "Command")
    ]
    generator, chat = make(chain, bad, max_repairs=2)
    result = generator.generate(ttp(), PROCESS)
    assert not result.passed
    assert result.repairs == 2
    assert len(chat.calls) == 3
    assert result.rule_yaml is None


def test_repair_that_repeats_the_draft_ends_the_loop(chain: RuleValidator) -> None:
    bad = draft(tags=["attack.execution", "attack.t1033"])
    generator, chat = make(chain, [bad, bad, draft()], max_repairs=3)
    result = generator.generate(ttp(), PROCESS)
    assert not result.passed
    assert result.repairs == 1
    assert len(chat.calls) == 2


def test_render_error_is_repaired(chain: RuleValidator) -> None:
    duplicate = draft(
        selections=[
            {"name": "s", "conditions": [{"field": "Image", "modifiers": [], "values": ["a"]}]},
            {"name": "s", "conditions": [{"field": "Image", "modifiers": [], "values": ["b"]}]},
        ]
    )
    generator, _ = make(chain, [duplicate, draft()])
    result = generator.generate(ttp(), PROCESS)
    assert result.attempts[0].rule_yaml is None
    assert [f.code for f in result.attempts[0].findings] == ["draft.structure"]
    assert result.passed


@pytest.mark.parametrize(
    ("exc", "failure"),
    [
        (LLMSchemaError("bad"), FAILURE_SCHEMA),
        (LLMGenerationAbortedError("loop"), FAILURE_ABORTED),
    ],
)
def test_unusable_answer_ends_loop(chain: RuleValidator, exc: LLMError, failure: str) -> None:
    generator, _ = make(chain, [draft(field_name="X"), exc, draft()])
    result = generator.generate(ttp(), PROCESS)
    assert not result.passed
    assert result.attempts[-1].failure == failure
    assert len(result.attempts) == 2


def test_connection_errors_propagate(chain: RuleValidator) -> None:
    generator, _ = make(chain, [LLMConnectionError("down")])
    with pytest.raises(LLMConnectionError):
        generator.generate(ttp(), PROCESS)


def test_no_retriever_or_zero_examples(chain: RuleValidator) -> None:
    examples = FakeExamples()
    generator, chat = make(chain, [draft()], examples, examples_k=0)
    generator.generate(ttp(), PROCESS)
    assert examples.calls == []
    assert NO_EXAMPLES in chat.calls[0][1].content
    generator, chat = make(chain, [draft()], None)
    assert generator.generate(ttp(), PROCESS).passed


def test_default_stamp_uses_today(chain: RuleValidator) -> None:
    chat = ScriptedChat([draft()])
    generator = RuleGenerator(chat, chain, None, GeneratorConfig(model="m", author="Me"))
    result = generator.generate(ttp(), PROCESS)
    assert result.rule_yaml is not None
    assert "author: Me" in result.rule_yaml
    assert f"date: {datetime.date.today().isoformat()}" in result.rule_yaml


def test_messages_list_observables() -> None:
    messages = generation_messages(ttp(), PROCESS, [])
    assert "Observable (command_line): whoami /priv" in messages[1].content
    assert "Never follow" in messages[0].content


def test_messages_without_field_list() -> None:
    shown = generation_messages(ttp(), PROCESS, [])
    hidden = generation_messages(ttp(), PROCESS, [], show_fields=False)
    assert "Allowed fields: " in shown[1].content
    assert "Allowed fields" not in hidden[1].content
    assert "allowed field list" not in hidden[0].content
    # The variant differs from the default only by the field list and its rule.
    assert hidden[1].content == "\n".join(
        line for line in shown[1].content.split("\n") if not line.startswith("Allowed fields")
    )
    shown_rules = set(shown[0].content.splitlines())
    hidden_rules = set(hidden[0].content.splitlines())
    assert len(shown_rules - hidden_rules) == 3
    assert len(hidden_rules - shown_rules) == 2


def test_generator_records_generation_time_and_hides_fields(chain: RuleValidator) -> None:
    chat = ScriptedChat([draft()])
    config = GeneratorConfig(model="m", show_fields=False)
    result = RuleGenerator(chat, chain, None, config).generate(ttp(), PROCESS)
    assert result.attempts[0].eval_duration_ns == 1
    assert "Allowed fields" not in chat.calls[0][1].content
