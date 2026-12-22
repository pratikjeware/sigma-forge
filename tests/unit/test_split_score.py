import datetime
import json
import sqlite3
from pathlib import Path

import pytest

from forge.execute.loader import EventStore
from forge.execute.split import Split, SplitError, TableSplit, halves, parse_time, split_table
from forge.score import (
    MAX_SAMPLE_CHARS,
    MAX_SAMPLES,
    MAX_VALUE_CHARS,
    DatasetScorer,
    Score,
    ScoringError,
    render_event,
)
from tests.detection_factories import CANARY, timed_event, timed_store
from tests.factories import BACKDOOR_KEY_RULE, WHOAMI_RULE, entry
from tests.rule_factories import rule_yaml


@pytest.fixture
def store(tmp_path: Path) -> EventStore:
    return timed_store(tmp_path)


def _raw(store: EventStore, rows: frozenset[int]) -> list[dict[str, str]]:
    return [
        json.loads(
            store.connection.execute(
                "SELECT _raw FROM windows_sysmon WHERE _row = ?", (r,)
            ).fetchone()[0]
        )
        for r in sorted(rows)
    ]


def test_parse_time_variants() -> None:
    assert parse_time("2021-03-02T21:18:24Z").tzinfo is datetime.UTC
    assert parse_time("2021-03-02T21:18:24").tzinfo is datetime.UTC
    assert parse_time("2024-03-28T08:39:54.374Z").microsecond == 374000
    with pytest.raises(SplitError, match="not an ISO 8601"):
        parse_time("yesterday")


def test_halves_puts_the_later_half_and_the_odd_event_in_held_out() -> None:
    t = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    assert halves([]) == ([], [])
    assert halves([(t, 7)]) == ([], [7])
    later = t + datetime.timedelta(seconds=1)
    assert halves([(later, 1), (t, 2)]) == ([2], [1])


def test_split_is_by_time_per_dataset_and_label(store: EventStore) -> None:
    split = split_table(store, "windows_sysmon")
    assert not split.dev & split.held_out
    assert split.dev | split.held_out == store.row_ids("windows_sysmon")
    held = _raw(store, split.held_out)
    dev = _raw(store, split.dev)
    # The later malicious events (with the canary) and the later benign ones are held out.
    assert sum(CANARY in e["CommandLine"] for e in held) == 2
    assert not any(CANARY in e["CommandLine"] for e in dev)
    assert {e["CommandLine"] for e in held} >= {"notepad.exe late.txt", "whoami /user"}
    assert {e["CommandLine"] for e in dev} >= {"notepad.exe early.txt", "notepad.exe a.txt"}
    assert split.rows(Split.DEV) == split.dev


def test_split_is_deterministic(store: EventStore) -> None:
    assert split_table(store, "windows_sysmon") == split_table(store, "windows_sysmon")


def test_split_of_a_missing_table_is_empty(store: EventStore) -> None:
    assert split_table(store, "aws_cloudtrail") == TableSplit(
        "aws_cloudtrail", frozenset(), frozenset()
    )


def test_split_needs_a_time_field(store: EventStore, tmp_path: Path) -> None:
    store.connection.execute("CREATE TABLE azure_signinlogs (_row INTEGER PRIMARY KEY, x TEXT)")
    with pytest.raises(SplitError, match="No event-time field"):
        split_table(store, "azure_signinlogs")
    content = b'{"eventName": "ListBuckets"}\n'
    (tmp_path / "ct.json").write_bytes(content)
    store.load(
        entry("ct", content, fmt="json_lines", product="aws", service="cloudtrail"),
        tmp_path / "ct.json",
    )
    with pytest.raises(SplitError, match="No event-time field"):
        split_table(store, "aws_cloudtrail")


def test_split_rejects_events_without_time(tmp_path: Path) -> None:
    store = EventStore(sqlite3.connect(":memory:"))
    lines = [
        timed_event(1, "a.exe", "a /priv"),
        timed_event(2, "b.exe", "b").replace(
            "<TimeCreated SystemTime='2026-01-01T10:02:00.1234567Z'/>", ""
        ),
    ]
    content = ("\n".join(lines) + "\n").encode()
    (tmp_path / "d.log").write_bytes(content)
    store.load(entry("d", content), tmp_path / "d.log")
    with pytest.raises(SplitError, match="has no TimeCreated_SystemTime"):
        split_table(store, "windows_sysmon")


def test_score_from_counts_edge_cases() -> None:
    nothing = Score.from_counts(malicious=0, benign=0, tp=0, fp=0)
    assert (nothing.precision, nothing.recall, nothing.f1, nothing.noise_per_10k) == (
        None,
        None,
        None,
        None,
    )
    assert nothing.zero_hit
    noisy = Score.from_counts(malicious=0, benign=100, tp=0, fp=2)
    assert noisy.f1 == 0.0
    assert noisy.noise_per_10k == 200.0
    perfect = Score.from_counts(malicious=3, benign=10, tp=3, fp=0)
    assert (perfect.precision, perfect.recall, perfect.f1, perfect.fn) == (1.0, 1.0, 1.0, 0)
    assert not perfect.zero_hit


def test_scorer_counts_only_its_split(store: EventStore) -> None:
    split = split_table(store, "windows_sysmon")
    broad = rule_yaml(
        detection="    selection:\n        Image|endswith: '.exe'\n    condition: selection\n"
    )
    dev = DatasetScorer(store, "whoami", split, Split.DEV, lambda f: True).test(broad)
    held = DatasetScorer(store, "whoami", split, Split.HELD_OUT, lambda f: True).test(broad)
    assert dev.score == Score.from_counts(malicious=2, benign=2, tp=2, fp=2)
    assert held.score == Score.from_counts(malicious=2, benign=2, tp=2, fp=2)
    assert len(dev.fp_samples) == 2
    assert not any(CANARY in s for s in (*dev.fn_samples, *dev.fp_samples))


def test_scorer_samples_missed_events(store: EventStore) -> None:
    split = split_table(store, "windows_sysmon")
    narrow = rule_yaml(
        detection=(
            "    selection:\n        CommandLine|contains: '/fo list'\n    condition: selection\n"
        )
    )
    test = DatasetScorer(store, "whoami", split, Split.DEV, lambda f: f == "CommandLine").test(
        narrow
    )
    assert test.score is not None
    assert (test.score.tp, test.score.fn, test.score.fp) == (1, 1, 0)
    assert test.fn_samples == ('{"CommandLine": "whoami /priv"}',)
    assert test.fp_samples == ()


def test_scorer_reports_rules_that_cannot_run(store: EventStore) -> None:
    split = split_table(store, "windows_sysmon")
    scorer = DatasetScorer(store, "whoami", split, Split.DEV, lambda f: True)
    keyword = rule_yaml(detection="    keywords:\n        - whoami\n    condition: keywords\n")
    failed = scorer.test(keyword)
    assert failed.score is None
    assert failed.error is not None
    other_table = scorer.test(BACKDOOR_KEY_RULE)
    assert other_table.score is None
    assert "keep the given log source" in (other_table.error or "")
    assert scorer.test(WHOAMI_RULE).score is not None


def test_scorer_rejects_unknown_dataset_or_table(store: EventStore) -> None:
    split = split_table(store, "windows_sysmon")
    with pytest.raises(ScoringError, match="not loaded"):
        DatasetScorer(store, "nope", split, Split.DEV, lambda f: True)
    wrong = TableSplit("aws_cloudtrail", frozenset(), frozenset())
    with pytest.raises(ScoringError, match="not aws_cloudtrail"):
        DatasetScorer(store, "whoami", wrong, Split.DEV, lambda f: True)


def test_render_event_bounds_values_and_size() -> None:
    long = {f"F{i:03d}": "x" * 1000 for i in range(20)}
    rendered = render_event(json.dumps(long), lambda f: True)
    assert len(rendered) == MAX_SAMPLE_CHARS
    one = render_event(json.dumps({"A": "y" * 1000}), lambda f: True)
    assert one == json.dumps({"A": "y" * MAX_VALUE_CHARS})


def test_samples_are_capped(tmp_path: Path) -> None:
    store = EventStore(sqlite3.connect(":memory:"))
    lines = [timed_event(i, "w.exe", f"w /priv {i}") for i in range(20)]
    content = ("\n".join(lines) + "\n").encode()
    (tmp_path / "d.log").write_bytes(content)
    store.load(entry("d", content), tmp_path / "d.log")
    split = split_table(store, "windows_sysmon")
    never = rule_yaml(
        detection="    selection:\n        Image: none.exe\n    condition: selection\n"
    )
    test = DatasetScorer(store, "d", split, Split.DEV, lambda f: True).test(never)
    assert test.score is not None
    assert test.score.fn == 10
    assert test.score.zero_hit
    assert len(test.fn_samples) == MAX_SAMPLES


def test_condition_hits_only_for_imperfect_rules_and_mapping_selections(store: EventStore) -> None:
    scorer = DatasetScorer(
        store, "whoami", split_table(store, "windows_sysmon"), Split.DEV, lambda _: True
    )
    assert scorer.test(rule_yaml()).conditions == ()
    detection = (
        "    a:\n        Image|endswith: '\\whoami.exe'\n        CommandLine|contains: zzz\n"
        "    b:\n        - Image: x\n        - Image: y\n    condition: a or b\n"
    )
    hits = scorer.test(rule_yaml(detection=detection)).conditions
    assert [(h.selection, h.condition, h.tp, h.fp) for h in hits] == [
        ("a", 'Image|endswith: "\\\\whoami.exe"', 2, 0),
        ("a", 'CommandLine|contains: "zzz"', 0, 0),
    ]
