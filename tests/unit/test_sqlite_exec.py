import json
import sqlite3
from pathlib import Path

import pytest

from forge.execute.evaluate import EvaluationError, evaluate_rule
from forge.execute.loader import EventStore
from forge.execute.sqlite_exec import (
    SUPPORTED_LOGSOURCES,
    ExecutorError,
    SigmaExecutor,
    compile_rule,
)
from tests.factories import BACKDOOR_KEY_RULE, WHOAMI_RULE, cloudtrail_records, entry, sysmon_lines


def rule(logsource: str, detection: str, title: str = "Test rule") -> str:
    return (
        f"title: {title}\nid: 11111111-2222-3333-4444-555555555555\nstatus: test\n"
        f"logsource:\n{logsource}\ndetection:\n{detection}\nlevel: low\n"
    )


SYSMON_SOURCE = "    product: windows\n    service: sysmon"


@pytest.fixture
def store(tmp_path: Path) -> EventStore:
    store = EventStore(sqlite3.connect(":memory:"))
    content = ("\n".join(sysmon_lines()) + "\n").encode()
    path = tmp_path / "sysmon.log"
    path.write_bytes(content)
    store.load(entry("whoami", content), path)
    other = ("\n".join(sysmon_lines()[2:]) + "\n").encode()
    (tmp_path / "other.log").write_bytes(other)
    store.load(entry("other", other), tmp_path / "other.log")
    return store


def test_compile_routes_category_to_sysmon_with_event_id() -> None:
    compiled = compile_rule(WHOAMI_RULE)
    assert compiled.table == "windows_sysmon"
    assert compiled.title == "Whoami Privilege Discovery (test)"
    assert "EventID" in compiled.required_fields
    assert {"Image", "CommandLine"} <= set(compiled.required_fields)


def test_every_supported_logsource_routes() -> None:
    for source in SUPPORTED_LOGSOURCES:
        logsource = f"    product: {source.product}\n    service: {source.service}"
        compiled = compile_rule(rule(logsource, "    sel:\n        a: b\n    condition: sel"))
        assert compiled.table == source.table


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (
            rule(
                "    product: linux\n    service: auditd", "    s:\n        a: b\n    condition: s"
            ),
            "has no table",
        ),
        (
            rule(SYSMON_SOURCE, "    keywords:\n        - evil\n    condition: keywords"),
            "cannot convert",
        ),
        ("title: [unterminated", "cannot convert"),
    ],
)
def test_compile_errors(text: str, message: str) -> None:
    with pytest.raises(ExecutorError, match=message):
        compile_rule(text)


def test_correlation_rule_is_rejected() -> None:
    base = rule(SYSMON_SOURCE, "    s:\n        a: b\n    condition: s", "Base")
    base = base.replace("title: Base\n", "title: Base\nname: base_rule\n")
    correlation = (
        "title: Many\nid: 99999999-2222-3333-4444-555555555555\ncorrelation:\n"
        "    type: event_count\n    rules:\n        - base_rule\n    group-by:\n"
        "        - Computer\n    timespan: 1h\n    condition:\n        gte: 2\n"
    )
    with pytest.raises(ExecutorError, match="Expected one event"):
        compile_rule(base + "---\n" + correlation)


def test_run_matches_and_dataset_filter(store: EventStore) -> None:
    executor = SigmaExecutor(store)
    matches = executor.run(WHOAMI_RULE)
    assert store.count_by_dataset("windows_sysmon", matches.row_ids) == {"whoami": 2}
    assert executor.run(WHOAMI_RULE, dataset_ids=["other"]).row_ids == frozenset()
    assert len(executor.run(WHOAMI_RULE, dataset_ids=["whoami", "other"]).row_ids) == 2


def test_regex_and_missing_column(store: EventStore) -> None:
    executor = SigmaExecutor(store)
    regex = rule(
        SYSMON_SOURCE, "    s:\n        CommandLine|re: '^whoami +/priv$'\n    condition: s"
    )
    assert len(executor.run(regex).row_ids) == 2
    absent = rule(SYSMON_SOURCE, "    s:\n        NeverSeenField: x\n    condition: s")
    assert executor.run(absent).row_ids == frozenset()
    assert "neverseenfield" in store.columns("windows_sysmon")
    not_absent = rule(SYSMON_SOURCE, "    s:\n        NeverSeenField: x\n    condition: not s")
    assert len(executor.run(not_absent).row_ids) == 6


def test_empty_table_matches_nothing() -> None:
    store = EventStore(sqlite3.connect(":memory:"))
    matches = SigmaExecutor(store).run(WHOAMI_RULE)
    assert matches.row_ids == frozenset()
    assert store.columns("windows_sysmon") == {}


def test_query_failure_is_reported(store: EventStore) -> None:
    store.connection.execute("DROP TABLE windows_sysmon")
    store.connection.execute("CREATE TABLE windows_sysmon (_row INTEGER, _dataset TEXT)")
    store.columns("windows_sysmon")  # Cache a schema that will not match the query.
    store.connection.execute("DROP TABLE windows_sysmon")
    with pytest.raises(ExecutorError, match="failed on table"):
        SigmaExecutor(store).run(WHOAMI_RULE)


def test_fieldref_on_nested_cloudtrail(tmp_path: Path) -> None:
    store = EventStore(sqlite3.connect(":memory:"))
    content = json.dumps({"Records": cloudtrail_records()}).encode()
    (tmp_path / "ct.json").write_bytes(content)
    any_of = [{"all_of": [{"field": "eventName", "op": "equals", "values": ["CreateAccessKey"]}]}]
    ds = entry(
        "ct", content, fmt="json_records", product="aws", service="cloudtrail", any_of=any_of
    )
    store.load(ds, tmp_path / "ct.json")
    result = evaluate_rule(store, BACKDOOR_KEY_RULE, "ct")
    # alice creating a key for bob matches; carol creating her own does not.
    assert (result.malicious_events, result.true_positives, result.false_negatives) == (2, 1, 1)
    assert result.recall == 0.5


def test_evaluate_rule_counts(store: EventStore) -> None:
    result = evaluate_rule(store, WHOAMI_RULE, "whoami")
    assert result.table == "windows_sysmon"
    assert (result.malicious_events, result.true_positives, result.false_positives) == (2, 2, 0)
    assert (result.benign_events_elsewhere, result.benign_matches_elsewhere) == (2, 0)
    assert result.recall == 1.0
    notepad = rule(SYSMON_SOURCE, "    s:\n        Image|endswith: notepad.exe\n    condition: s")
    noisy = evaluate_rule(store, notepad, "whoami")
    assert (noisy.true_positives, noisy.false_positives, noisy.benign_matches_elsewhere) == (
        0,
        1,
        1,
    )


def test_evaluate_without_malicious_events(tmp_path: Path) -> None:
    store = EventStore(sqlite3.connect(":memory:"))
    content = (sysmon_lines()[2] + "\n").encode()
    (tmp_path / "b.log").write_bytes(content)
    store.load(entry("benign", content), tmp_path / "b.log")
    assert evaluate_rule(store, WHOAMI_RULE, "benign").recall is None


def test_evaluate_errors(store: EventStore) -> None:
    with pytest.raises(EvaluationError, match="not loaded"):
        evaluate_rule(store, WHOAMI_RULE, "missing")
    with pytest.raises(EvaluationError, match="queries table aws_cloudtrail"):
        evaluate_rule(store, BACKDOOR_KEY_RULE, "whoami")
