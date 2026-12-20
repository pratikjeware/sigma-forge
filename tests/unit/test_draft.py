import datetime
import uuid

import pytest
import yaml
from pydantic import ValidationError

from forge.generate.draft import (
    DraftError,
    RuleDraft,
    RuleMetadata,
    detection_mapping,
    render_rule,
)
from tests.generation_factories import draft

META = RuleMetadata(
    id=uuid.UUID(int=5, version=4), date=datetime.date(2026, 12, 20), author="Tester"
)
LOGSOURCE = {"product": "windows", "category": "process_creation"}


def test_render_round_trips_through_yaml() -> None:
    text = render_rule(RuleDraft.model_validate(draft()), LOGSOURCE, META)
    rule = yaml.safe_load(text)
    assert list(rule)[:4] == ["title", "id", "status", "description"]
    assert rule["status"] == "experimental"
    assert rule["id"] == str(META.id)
    assert rule["date"] == datetime.date(2026, 12, 20)
    assert rule["logsource"] == LOGSOURCE
    assert rule["detection"]["selection"]["Image|endswith"] == "\\whoami.exe"
    assert rule["detection"]["condition"] == "selection"


def test_integers_lists_and_modifier_chains() -> None:
    selections: list[dict[str, object]] = [
        {
            "name": "selection",
            "conditions": [
                {"field": "EventID", "modifiers": [], "values": ["4769"]},
                {"field": "Status", "modifiers": [], "values": ["0x17", "007"]},
                {"field": "CommandLine", "modifiers": ["contains", "all"], "values": ["a", "b"]},
                {"field": "Port", "modifiers": ["contains"], "values": ["445"]},
            ],
        }
    ]
    detection = detection_mapping(RuleDraft.model_validate(draft(selections=selections)))
    selection = detection["selection"]
    assert selection == {
        "EventID": 4769,
        "Status": ["0x17", "007"],
        "CommandLine|contains|all": ["a", "b"],
        "Port|contains": "445",
    }


@pytest.mark.parametrize(
    ("selections", "message"),
    [
        (
            [
                {"name": "sel", "conditions": [{"field": "A", "modifiers": [], "values": ["x"]}]},
                {"name": "sel", "conditions": [{"field": "B", "modifiers": [], "values": ["y"]}]},
            ],
            "used twice or reserved",
        ),
        (
            [
                {
                    "name": "condition",
                    "conditions": [{"field": "A", "modifiers": [], "values": ["x"]}],
                }
            ],
            "used twice or reserved",
        ),
        (
            [
                {
                    "name": "sel",
                    "conditions": [
                        {"field": "A", "modifiers": ["contains"], "values": ["x"]},
                        {"field": "A", "modifiers": ["contains"], "values": ["y"]},
                    ],
                }
            ],
            "has `A|contains` twice",
        ),
    ],
)
def test_draft_errors(selections: list[dict[str, object]], message: str) -> None:
    with pytest.raises(DraftError, match=message):
        detection_mapping(RuleDraft.model_validate(draft(selections=selections)))


@pytest.mark.parametrize(
    "change",
    [
        {"level": "severe"},
        {"selections": []},
        {"title": "x" * 121},
        {"extra": 1},
        {
            "selections": [
                {
                    "name": "Bad Name",
                    "conditions": [{"field": "A", "modifiers": [], "values": ["x"]}],
                }
            ]
        },
        {
            "selections": [
                {
                    "name": "s",
                    "conditions": [{"field": "A", "modifiers": ["fuzzy"], "values": ["x"]}],
                }
            ]
        },
        {
            "selections": [
                {
                    "name": "s",
                    "conditions": [{"field": "A|contains", "modifiers": [], "values": ["x"]}],
                }
            ]
        },
    ],
)
def test_schema_rejects_bad_drafts(change: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        RuleDraft.model_validate({**draft(), **change})
