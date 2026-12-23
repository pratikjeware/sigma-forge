from pathlib import Path

import pytest
from sigma.rule import SigmaRule

from forge.validate.logic import ReportText, check_logic
from tests.attack_factories import catalog as make_catalog
from tests.rule_factories import rule_yaml, validator

REPORT = ReportText(
    prose="The actors used a tool to collect Active Directory\nWeb Services data.",
    observables=("tool.exe --collect all domain user data",),
)


def rule(detection: str) -> SigmaRule:
    return SigmaRule.from_yaml(rule_yaml(detection=detection))


def two_events(condition: str, first: str = "EventID: 5145", second: str = "EventID: 4768") -> str:
    return f"    a:\n        {first}\n    b:\n        {second}\n    condition: {condition}\n"


def codes(detection: str, report: ReportText | None = None) -> list[str]:
    return [f.code for f in check_logic(rule(detection), report)]


def test_two_event_ids_can_never_match() -> None:
    [finding] = check_logic(rule(two_events("a and b")))
    assert finding.code == "logic.contradiction"
    assert "requires `EventID` to be 5145 and also 4768" in finding.message


@pytest.mark.parametrize(
    ("condition", "first", "second"),
    [
        ("a or b", "EventID: 5145", "EventID: 4768"),
        ("a and not b", "EventID: 5145", "EventID: 4768"),
        ("a and b", "EventID: [5145, 4768]", "EventID: 4768"),
        ("a and b", "eventName: CopySnapshot", "eventName: copysnapshot"),
        ("a and b", "eventName|startswith: Copy", "eventName: CopySnapshot"),
        ("a and b", "Image: a.exe", "Image: b.exe"),
    ],
)
def test_satisfiable_conditions_pass(condition: str, first: str, second: str) -> None:
    assert codes(two_events(condition, first, second)) == []


def test_contradiction_inside_alternatives() -> None:
    # Both branches of the OR need 4662, which the other selection rules out.
    detection = (
        "    a:\n        - EventID: 4662\n          ObjectName: x\n"
        "        - EventID: 4662\n          ObjectName: y\n"
        "    b:\n        EventID: 5136\n    condition: a and b\n"
    )
    assert codes(detection) == ["logic.contradiction"]
    # One branch without an event ID leaves the rule satisfiable.
    assert codes(detection.replace("- EventID: 4662\n          ObjectName: y", "- User: y")) == []


def test_partial_event_id_is_rejected() -> None:
    detection = "    a:\n        EventID|contains: '4662'\n    condition: a\n"
    assert codes(detection) == ["logic.event-id"]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Active Directory Web Services", ["logic.report-text"]),  # across a line break
        ("active directory web services", ["logic.report-text"]),
        ("Active Directory Web", []),  # too short to tell from a name
        ("Exchange Windows Permissions Group", []),  # not in the report
        ("collect all domain user", []),  # part of an observable
    ],
)
def test_report_phrases_in_command_lines(value: str, expected: list[str]) -> None:
    detection = f"    a:\n        CommandLine|contains: '{value}'\n    condition: a\n"
    assert codes(detection, REPORT) == expected
    assert codes(detection) == []  # nothing to compare with


def test_chain_skips_logic_when_the_condition_is_invalid(tmp_path: Path) -> None:
    chain = validator(tmp_path, make_catalog(tmp_path))
    broken = chain.validate(rule_yaml(detection=two_events("a and missing")))
    assert [f.code for f in broken.findings if f.code.startswith("logic")] == []
    assert any(f.code == "sigma.condition" for f in broken.findings)
    clash = chain.validate(rule_yaml(detection=two_events("a and b")))
    assert "logic.contradiction" in [f.code for f in clash.errors]
