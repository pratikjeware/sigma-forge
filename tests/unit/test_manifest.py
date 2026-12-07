import json
from pathlib import Path
from typing import Any

import pytest

from forge.datasets.manifest import (
    EXAMPLE_MANIFEST,
    MAX_MANIFEST_BYTES,
    Condition,
    DatasetFormat,
    ManifestError,
    load_manifest,
    parse_manifest,
)
from tests.factories import entry, manifest_yaml, write


def base() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(manifest_yaml([entry("one", b"x")]))
    return data


def test_example_manifest_is_valid() -> None:
    manifest = parse_manifest(EXAMPLE_MANIFEST)
    assert manifest.datasets[0].logsource.table == "windows_sysmon"
    assert manifest.get("example").file_name == "example.log"


def test_url_for_pins_commit() -> None:
    manifest = parse_manifest(manifest_yaml([entry("one", b"x")]))
    assert manifest.url_for(manifest.datasets[0]) == (
        "https://media.githubusercontent.com/media/splunk/attack_data/"
        + "a" * 40
        + "/datasets/one.log"
    )


def test_json_formats_get_json_suffix() -> None:
    assert entry("j", b"x", fmt="json_lines").file_name == "j.json"
    assert entry("r", b"x", fmt="json_records").format is DatasetFormat.JSON_RECORDS


@pytest.mark.parametrize(
    ("op", "values", "field_value", "expected"),
    [
        ("equals", ["1"], "1", True),
        ("equals", ["ABC"], "abc", True),
        ("contains", ["priv"], "whoami /PRIV", True),
        ("startswith", ["who"], "whoami", True),
        ("endswith", ["\\whoami.exe"], "C:\\Windows\\whoami.EXE", True),
        ("endswith", ["x", "mi"], "whoami", True),
        ("contains", ["nope"], "whoami", False),
    ],
)
def test_condition_ops(op: str, values: list[str], field_value: str, expected: bool) -> None:
    condition = Condition.model_validate({"field": "f", "op": op, "values": values})
    assert condition.matches({"f": field_value}) is expected


def test_condition_absent_field_is_false() -> None:
    condition = Condition.model_validate({"field": "f", "op": "contains", "values": ["a"]})
    assert condition.matches({"g": "a"}) is False


def test_filter_is_or_of_ands() -> None:
    filt = entry(
        "e",
        b"x",
        any_of=[
            {
                "all_of": [
                    {"field": "a", "op": "equals", "values": ["1"]},
                    {"field": "b", "op": "equals", "values": ["2"]},
                ]
            },
            {"all_of": [{"field": "c", "op": "equals", "values": ["3"]}]},
        ],
    ).malicious_filter
    assert filt.matches({"a": "1", "b": "2"})
    assert not filt.matches({"a": "1"})
    assert filt.matches({"c": "3"})


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda d: d["datasets"].append(d["datasets"][0]), "duplicate dataset id"),
        (lambda d: d["datasets"][0].update(source="other"), "source"),
        (lambda d: d["datasets"][0].update(path="datasets/../etc/passwd"), "'..'"),
        (lambda d: d["datasets"][0].update(technique_ids=["T99"]), "technique_ids"),
        (lambda d: d["datasets"][0].update(sha256="xyz"), "sha256"),
        (lambda d: d["datasets"][0].update(extra="nope"), "extra"),
        (lambda d: d.update(sources={}), "undeclared source"),
        (
            lambda d: d["sources"]["splunk/attack_data"].update(base_url="http://evil.test/x"),
            "https URL",
        ),
        (
            lambda d: d["sources"]["splunk/attack_data"].update(
                base_url="https://raw.githubusercontent.com/x?y=1"
            ),
            "query",
        ),
    ],
)
def test_invalid_manifests_are_rejected(mutate: Any, message: str) -> None:
    data = base()
    mutate(data)
    with pytest.raises(ManifestError, match=message):
        parse_manifest(json.dumps(data))


def test_malformed_yaml() -> None:
    with pytest.raises(ManifestError, match="not valid YAML"):
        parse_manifest("version: [1")


def test_get_unknown_dataset() -> None:
    with pytest.raises(ManifestError, match="Unknown dataset 'nope'"):
        parse_manifest(EXAMPLE_MANIFEST).get("nope")


def test_load_manifest_from_file(tmp_path: Path) -> None:
    path = write(tmp_path / "m.yaml", EXAMPLE_MANIFEST)
    assert len(load_manifest(path).datasets) == 1


def test_load_manifest_missing(tmp_path: Path) -> None:
    with pytest.raises(ManifestError, match="Cannot read manifest"):
        load_manifest(tmp_path / "missing.yaml")


def test_load_manifest_too_large(tmp_path: Path) -> None:
    path = write(tmp_path / "m.yaml", "#" * (MAX_MANIFEST_BYTES + 1))
    with pytest.raises(ManifestError, match="limit"):
        load_manifest(path)


def test_repository_manifest_meets_m1_size() -> None:
    root = Path(__file__).resolve().parents[2]
    manifest = load_manifest(root / "datasets" / "manifest.yaml")
    assert len(manifest.datasets) >= 40
    assert all(e.reference_rule for e in manifest.datasets)
