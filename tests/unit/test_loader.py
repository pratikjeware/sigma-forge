import json
import sqlite3
from pathlib import Path

import pytest

from forge.execute import loader
from forge.execute.loader import EventStore, LoaderError, quote_identifier
from tests.factories import cloudtrail_records, entry, sysmon_lines, win_event, write


@pytest.fixture
def store() -> EventStore:
    return EventStore(sqlite3.connect(":memory:"))


def sysmon_file(tmp_path: Path, lines: list[str] | None = None) -> tuple[Path, bytes]:
    content = ("\n".join(lines or sysmon_lines()) + "\n").encode()
    path = tmp_path / "sysmon.log"
    path.write_bytes(content)
    return path, content


def test_quote_identifier_rejects_empty_and_nul() -> None:
    for bad in ("", "a\x00b"):
        with pytest.raises(LoaderError, match="Invalid column name"):
            quote_identifier(bad)


def test_load_labels_and_stores_events(store: EventStore, tmp_path: Path) -> None:
    path, content = sysmon_file(tmp_path)
    result = store.load(entry("ds_one", content), path)
    assert (result.table, result.events, result.malicious, result.skipped) == (
        "windows_sysmon",
        4,
        2,
        False,
    )
    assert store.loaded() == {"ds_one": "windows_sysmon"}
    assert len(store.row_ids("windows_sysmon", dataset_id="ds_one", malicious=True)) == 2
    assert len(store.row_ids("windows_sysmon", malicious=False)) == 2
    raw = store.connection.execute("SELECT _raw FROM windows_sysmon WHERE _row = 1").fetchone()[0]
    assert json.loads(raw)["CommandLine"] == "whoami  /priv"
    # NOCASE collation: equality is case-insensitive, like Sigma.
    hits = store.connection.execute(
        "SELECT count(*) FROM windows_sysmon WHERE CommandLine = 'NOTEPAD.EXE'"
    ).fetchone()[0]
    assert hits == 1


def test_reload_unchanged_is_skipped(store: EventStore, tmp_path: Path) -> None:
    path, content = sysmon_file(tmp_path)
    store.load(entry("ds_one", content), path)
    again = store.load(entry("ds_one", content), path)
    assert (again.skipped, again.events, again.malicious) == (True, 4, 2)
    assert len(store.row_ids("windows_sysmon")) == 4


def test_changed_labels_replace_rows(store: EventStore, tmp_path: Path) -> None:
    path, content = sysmon_file(tmp_path)
    store.load(entry("ds_one", content), path)
    notepad = [{"all_of": [{"field": "Image", "op": "endswith", "values": ["notepad.exe"]}]}]
    result = store.load(entry("ds_one", content, any_of=notepad), path)
    assert (result.skipped, result.malicious) == (False, 1)
    assert len(store.row_ids("windows_sysmon")) == 4


def test_dataset_moving_tables_removes_old_rows(store: EventStore, tmp_path: Path) -> None:
    path, content = sysmon_file(tmp_path)
    store.load(entry("ds_one", content), path)
    store.load(entry("ds_one", content, service="security"), path)
    assert store.loaded() == {"ds_one": "windows_security"}
    assert store.row_ids("windows_sysmon") == frozenset()
    assert len(store.row_ids("windows_security")) == 4


def test_nested_json_and_case_duplicates(store: EventStore, tmp_path: Path) -> None:
    records = [*cloudtrail_records(), {"eventName": "A", "EVENTNAME": "B"}]
    content = json.dumps({"Records": records}).encode()
    path = tmp_path / "ct.json"
    path.write_bytes(content)
    any_of = [{"all_of": [{"field": "eventName", "op": "equals", "values": ["CreateAccessKey"]}]}]
    ds = entry(
        "ct", content, fmt="json_records", product="aws", service="cloudtrail", any_of=any_of
    )
    assert store.load(ds, path).malicious == 2
    cols = store.columns("aws_cloudtrail")
    assert cols["useridentity.arn"] == "userIdentity.arn"
    last = store.connection.execute(
        'SELECT "eventName" FROM aws_cloudtrail ORDER BY _row DESC LIMIT 1'
    ).fetchone()[0]
    assert last == "A"  # The first spelling of a case-insensitive duplicate wins.


def test_parse_error_rolls_back_previous_contents(store: EventStore, tmp_path: Path) -> None:
    path, content = sysmon_file(tmp_path)
    store.load(entry("ds_one", content), path)
    bad = write(tmp_path / "bad.log", win_event(1, NewField="x") + "\n<Event>\n").read_bytes()
    with pytest.raises(LoaderError, match="Cannot load dataset ds_one"):
        store.load(entry("ds_one", bad), tmp_path / "bad.log")
    assert len(store.row_ids("windows_sysmon", dataset_id="ds_one")) == 4
    assert "newfield" not in store.columns("windows_sysmon")


def test_max_events_bound(store: EventStore, tmp_path: Path) -> None:
    path, content = sysmon_file(tmp_path)
    with pytest.raises(LoaderError, match="more than 2 events"):
        store.load(entry("ds_one", content), path, max_events=2)
    assert store.loaded() == {}


def test_reserved_prefix_field_is_rejected(store: EventStore, tmp_path: Path) -> None:
    path, content = sysmon_file(tmp_path, [win_event(1, _row="1")])
    with pytest.raises(LoaderError, match="reserved '_' column prefix"):
        store.load(entry("ds_one", content), path)


def test_column_limit(store: EventStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(loader, "MAX_FIELD_COLUMNS", 3)
    path, content = sysmon_file(tmp_path, [win_event(1, A="1", B="2")])
    with pytest.raises(LoaderError, match="exceed 3 field columns"):
        store.load(entry("ds_one", content), path)


def test_missing_table_queries(store: EventStore) -> None:
    assert store.columns("nope") == {}
    assert store.row_ids("nope") == frozenset()
    assert store.loaded() == {}


def test_count_by_dataset(store: EventStore, tmp_path: Path) -> None:
    path, content = sysmon_file(tmp_path)
    store.load(entry("ds_one", content), path)
    store.load(entry("ds_two", content), path)
    rows = store.row_ids("windows_sysmon", malicious=True)
    assert store.count_by_dataset("windows_sysmon", rows) == {"ds_one": 2, "ds_two": 2}
    assert store.count_by_dataset("windows_sysmon", []) == {}


def test_open_creates_parent_and_reports_errors(tmp_path: Path) -> None:
    store = EventStore.open(tmp_path / "sub" / "events.sqlite")
    store.close()
    assert (tmp_path / "sub" / "events.sqlite").is_file()
    blocker = write(tmp_path / "file", "x")
    with pytest.raises(LoaderError, match="Cannot open event store"):
        EventStore.open(blocker / "events.sqlite")
