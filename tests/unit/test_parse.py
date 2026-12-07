import json
from pathlib import Path

import pytest

from forge.datasets.manifest import DatasetFormat
from forge.execute import parse
from forge.execute.parse import DatasetParseError, flatten, iter_events
from tests.factories import NS, cloudtrail_records, sysmon_lines, win_event, write

XML = DatasetFormat.XML_WINEVENTLOG


def events(path: Path, fmt: DatasetFormat = XML) -> list[dict[str, str]]:
    return list(iter_events(path, fmt))


def test_flatten_nested_lists_and_scalars() -> None:
    assert flatten({"a": {"b": {"c": 1.5}}, "l": ["x"], "t": False, "n": None, "s": "v"}) == {
        "a.b.c": "1.5",
        "l": '["x"]',
        "t": "false",
        "s": "v",
    }


def test_flatten_depth_limit() -> None:
    deep: dict[str, object] = {}
    node = deep
    for _ in range(parse.MAX_DEPTH + 2):
        child: dict[str, object] = {}
        node["k"] = child
        node = child
    with pytest.raises(DatasetParseError, match="nesting deeper"):
        flatten(deep)


def test_windows_events(tmp_path: Path) -> None:
    path = write(tmp_path / "s.log", "\n".join(sysmon_lines()) + "\n\n")
    parsed = events(path)
    assert len(parsed) == 4
    first = parsed[0]
    assert first["EventID"] == "1"
    assert first["Channel"] == "Microsoft-Windows-Sysmon/Operational"
    assert first["Provider_Name"] == "Microsoft-Windows-Sysmon"
    assert first["Image"].endswith("whoami.exe")


def test_multiline_event_values_are_kept(tmp_path: Path) -> None:
    event = win_event(4698, channel="Security", TaskContent="<Task>\n  <Exec/>\n</Task>")
    path = write(tmp_path / "s.log", event + "\n" + win_event(1, Image="a.exe") + "\n")
    parsed = events(path)
    assert parsed[0]["TaskContent"] == "<Task>\n  <Exec/>\n</Task>"
    assert parsed[1]["Image"] == "a.exe"


def test_unnamed_data_userdata_and_rendering_info(tmp_path: Path) -> None:
    doc = (
        f"<Event xmlns='{NS}'><System><EventID Qualifiers='0'>104</EventID></System>"
        "<EventData><Data>one</Data><Data/><Data>two</Data><Data Name='Empty'/></EventData>"
        "<UserData><LogFileCleared><SubjectUserName>admin</SubjectUserName></LogFileCleared>"
        "</UserData><RenderingInfo><Message>rendered</Message></RenderingInfo></Event>"
    )
    parsed = events(write(tmp_path / "s.log", doc))[0]
    assert parsed["EventID"] == "104"
    assert parsed["EventID_Qualifiers"] == "0"
    assert json.loads(parsed["Data"]) == ["one", "two"]
    assert parsed["Empty"] == ""
    assert parsed["SubjectUserName"] == "admin"
    assert "Message" not in parsed


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("<Event><Broken></Event>", "invalid or unsafe XML"),
        ("<Other>x</Event>", "invalid or unsafe XML"),
        (
            '<?xml version="1.0"?><!DOCTYPE e [<!ENTITY a "aaaa">]><Event>&a;</Event>',
            "invalid or unsafe XML",
        ),
        ("<Event><a></b></Event>", "invalid or unsafe XML"),
    ],
)
def test_bad_or_unsafe_xml(tmp_path: Path, text: str, message: str) -> None:
    with pytest.raises(DatasetParseError, match=message):
        events(write(tmp_path / "s.log", text + "\n"))


def test_unterminated_event(tmp_path: Path) -> None:
    with pytest.raises(DatasetParseError, match="unterminated"):
        events(write(tmp_path / "s.log", f"<Event xmlns='{NS}'><System>\n"))


def test_line_and_event_size_limits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(parse, "MAX_LINE_BYTES", 50)
    with pytest.raises(DatasetParseError, match="line longer"):
        events(write(tmp_path / "a.log", "x" * 80 + "\n"))
    with pytest.raises(DatasetParseError, match="event longer"):
        events(write(tmp_path / "b.log", ("<Event>" + "y" * 30 + "\n") * 3))


def test_invalid_utf8(tmp_path: Path) -> None:
    path = tmp_path / "s.log"
    path.write_bytes(b"\xff\xfe<Event/>\n")
    with pytest.raises(DatasetParseError, match="UTF-8"):
        events(path)


def test_json_lines(tmp_path: Path) -> None:
    text = "\n".join(json.dumps(r) for r in cloudtrail_records()) + "\n\n"
    parsed = events(write(tmp_path / "c.json", text), DatasetFormat.JSON_LINES)
    assert len(parsed) == 3
    assert parsed[0]["userIdentity.arn"].endswith("alice")
    assert parsed[0]["responseElements.accessKey.userName"] == "bob"
    assert "responseElements" not in parsed[2]


@pytest.mark.parametrize(("line", "message"), [("{bad", "invalid JSON"), ("[1]", "JSON object")])
def test_bad_json_lines(tmp_path: Path, line: str, message: str) -> None:
    with pytest.raises(DatasetParseError, match=message):
        events(write(tmp_path / "c.json", line + "\n"), DatasetFormat.JSON_LINES)


def test_json_records(tmp_path: Path) -> None:
    path = write(tmp_path / "c.json", json.dumps({"Records": cloudtrail_records()}))
    assert len(events(path, DatasetFormat.JSON_RECORDS)) == 3


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ({"NotRecords": []}, "'Records' list"),
        ({"Records": [1]}, r"Records\[0\]"),
    ],
)
def test_bad_json_records(tmp_path: Path, document: object, message: str) -> None:
    path = write(tmp_path / "c.json", json.dumps(document))
    with pytest.raises(DatasetParseError, match=message):
        events(path, DatasetFormat.JSON_RECORDS)


def test_json_records_size_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(parse, "MAX_RECORDS_FILE_BYTES", 10)
    path = write(tmp_path / "c.json", json.dumps({"Records": cloudtrail_records()}))
    with pytest.raises(DatasetParseError, match="exceeds"):
        events(path, DatasetFormat.JSON_RECORDS)
