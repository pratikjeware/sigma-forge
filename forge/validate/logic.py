r"""Logic checks: a rule that is well formed but can never match real events.

``sigma check`` and the field dictionary say nothing about whether a rule can fire. The
first live run and the M4 benchmark produced valid rules that could not (ADR 0028), in
three ways that are visible without any test data:

* the condition requires two different event identities of one event, such as Security
  event 5145 **and** 4768 (``logic.contradiction``);
* an ``EventID`` is matched in part (``EventID|contains: 466``), which also matches
  unrelated events (``logic.event-id``);
* a command line is searched for a sentence of the report (``logic.report-text``).

All are errors, so the generator sends them back for repair.
"""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import reduce
from typing import Final

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionItem,
    ConditionOR,
)
from sigma.rule import SigmaRule
from sigma.types import SigmaNumber, SigmaString

from forge.validate.findings import Finding, error
from forge.validate.rule_items import detection_items

IDENTITY_FIELDS: Final = ("EventID", "eventName", "eventType")
"""Fields that say what an event is; each event has exactly one value of each."""

COMMAND_LINE_FIELDS: Final = ("CommandLine", "ParentCommandLine")
MIN_REPORT_WORDS: Final = 4
"""Shortest phrase taken for report text. SigmaHQ command-line values hold three-word
names such as ``Remote Desktop Users``, which a report may well mention too."""

_WORDS: Final = re.compile(rf"[A-Za-z]+(?: [A-Za-z]+){{{MIN_REPORT_WORDS - 1},}}")

_Required = Mapping[str, frozenset[str]]


@dataclass(frozen=True, slots=True)
class ReportText:
    """What a TTP says, split by whether it can appear in a log.

    Attributes:
        prose: The analyst's or report's sentences.
        observables: Literal values the report gives (commands, file names, API calls).
    """

    prose: str
    observables: tuple[str, ...] = ()


def check_logic(rule: SigmaRule, report: ReportText | None = None) -> list[Finding]:
    """Find conditions that no event, or no real command line, can satisfy.

    Args:
        rule: A parsed rule whose condition is valid.
        report: The TTP's text, to recognise phrases copied from it.

    Returns:
        ``logic.*`` errors.
    """
    findings = _contradictions(rule)
    for item in detection_items(rule):
        if item.field == "EventID" and any(_has_wildcard(v) for v in item.value):
            msg = (
                "Match `EventID` exactly: write the whole number with no modifier. Partial "
                "matches also hit unrelated events."
            )
            findings.append(error("logic.event-id", msg))
        elif item.field in COMMAND_LINE_FIELDS and report is not None:
            findings.extend(_report_text(item.field, map(str, item.value), report))
    return list(dict.fromkeys(findings))


def _has_wildcard(value: object) -> bool:
    return isinstance(value, SigmaString) and value.contains_special()


def _report_text(field: str, values: Iterable[str], report: ReportText) -> list[Finding]:
    prose = " ".join(report.prose.split()).lower()
    literal = "\n".join(report.observables).lower()
    copied = [
        text
        for text in (v.strip("* ") for v in values)
        if _WORDS.fullmatch(text) and text.lower() in prose and text.lower() not in literal
    ]
    return [
        error(
            "logic.report-text",
            f"`{field}` is searched for {text!r}, which is a phrase of the report, not part of "
            "a command. Remove it, or use the program name and arguments the attacker typed.",
        )
        for text in copied
    ]


def _contradictions(rule: SigmaRule) -> list[Finding]:
    clashes: list[tuple[str, frozenset[str], frozenset[str]]] = []
    for condition in rule.detection.parsed_condition:
        _required(condition.parsed, clashes)
    return [
        error(
            "logic.contradiction",
            f"The condition requires `{field}` to be {_either(one)} and also {_either(other)}, "
            "but a rule looks at one event at a time, so it can never match. Join these "
            "selections with `or`, or keep only the event that shows the behaviour best.",
        )
        for field, one, other in clashes
    ]


def _either(values: frozenset[str]) -> str:
    return " or ".join(sorted(values))


def _required(node: object, clashes: list[tuple[str, frozenset[str], frozenset[str]]]) -> _Required:
    """The identity values an event must have to satisfy ``node`` (absent field: any).

    Only exact values count, and a negated part requires nothing, so a clash is reported
    only when the condition is certainly impossible.
    """
    if isinstance(node, ConditionFieldEqualsValueExpression):
        exact = isinstance(node.value, SigmaNumber | SigmaString) and not _has_wildcard(node.value)
        if node.field in IDENTITY_FIELDS and exact:
            return {node.field: frozenset({str(node.value).lower()})}
        return {}
    if not isinstance(node, ConditionAND | ConditionOR):
        return {}
    children = [_required(child, clashes) for child in _args(node)]
    if isinstance(node, ConditionOR):
        shared = reduce(lambda a, b: a & b, (set(c) for c in children))
        return {f: frozenset().union(*(c[f] for c in children)) for f in shared}
    merged: dict[str, frozenset[str]] = {}
    for child in children:
        for name, values in child.items():
            seen = merged.get(name, values)
            if seen & values:
                merged[name] = seen & values
            else:
                clashes.append((name, seen, values))
    return merged


def _args(node: ConditionItem) -> list[object]:
    return list(node.args)
