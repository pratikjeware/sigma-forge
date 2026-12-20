from collections import Counter
from pathlib import Path

import pytest

from forge.execute.loader import EventStore
from forge.fields.dictionary import (
    MAX_DICTIONARY_BYTES,
    DictionaryLogSource,
    FieldDictionary,
    FieldDictionaryError,
    load_dictionaries,
    load_dictionary,
)
from forge.fields.reference import render_reference
from forge.fields.suggest import detection_fields, missing, observed_columns, sigmahq_field_usage

REPO = Path(__file__).resolve().parents[2]
GOOD = """\
logsource: {product: okta, service: okta}
description: Okta System Log.
sources:
  - title: Okta docs
    url: https://developer.okta.com/
    checked: 2026-12-20
fields:
  - eventType
  - debugContext.debugData.*
"""


def write(directory: Path, name: str, text: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{name}.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_load_and_lookup(tmp_path: Path) -> None:
    write(tmp_path, "okta", GOOD)
    dictionaries = load_dictionaries(tmp_path)
    okta = dictionaries.for_logsource({"product": "OKTA", "service": "okta", "category": None})
    assert okta is not None
    assert okta.name == "okta"
    assert okta.sources[0].checked.isoformat() == "2026-12-20"
    assert okta.allows("debugContext.debugData.requestUri")
    assert not okta.allows("debugContext")
    assert dictionaries.for_logsource({"product": "okta"}) is None
    assert dictionaries.by_name("okta") is okta
    assert dictionaries.by_name("nope") is None
    assert dictionaries.labels == ["okta/okta"]


def test_suggest_prefers_case_only_matches() -> None:
    d = FieldDictionary(
        name="w",
        logsource=DictionaryLogSource(product="windows", category="process_creation"),
        description="d",
        fields=("CommandLine", "ParentCommandLine", "Image"),
    )
    assert d.suggest("commandline")[0] == "CommandLine"
    assert d.suggest("Zzz") == []
    assert d.logsource.as_sigma() == {"product": "windows", "category": "process_creation"}


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("- a list\n", "must be a YAML mapping"),
        ("fields: [unclosed\n", "Cannot read"),
        (GOOD.replace("  - eventType\n", "  - eventType\n  - eventType\n"), "duplicate fields"),
        (GOOD.replace("eventType", "bad field"), "Invalid field dictionary"),
        (GOOD + "extra: 1\n", "Invalid field dictionary"),
    ],
)
def test_invalid_dictionary(tmp_path: Path, text: str, message: str) -> None:
    with pytest.raises(FieldDictionaryError, match=message):
        load_dictionary(write(tmp_path, "x", text))


def test_oversized_and_missing(tmp_path: Path) -> None:
    big = write(tmp_path, "big", "#" * (MAX_DICTIONARY_BYTES + 1))
    with pytest.raises(FieldDictionaryError, match="larger than"):
        load_dictionary(big)
    with pytest.raises(FieldDictionaryError, match="Cannot read"):
        load_dictionary(tmp_path / "missing.yaml")
    with pytest.raises(FieldDictionaryError, match="No field dictionaries"):
        load_dictionaries(tmp_path / "empty")


def test_two_files_for_one_logsource(tmp_path: Path) -> None:
    write(tmp_path, "a", GOOD)
    write(tmp_path, "b", GOOD)
    with pytest.raises(FieldDictionaryError, match="both describe okta/okta"):
        load_dictionaries(tmp_path)


def test_committed_dictionaries_are_valid_and_sourced() -> None:
    dictionaries = load_dictionaries(REPO / "field_dictionaries")
    labels = set(dictionaries.labels)
    assert {
        "windows/process_creation",
        "windows/registry_set",
        "windows/security",
        "aws/cloudtrail",
        "azure/signinlogs",
        "gcp/gcp.audit",
        "okta/okta",
        "linux/auditd",
    } == labels
    for d in dictionaries.dictionaries:
        assert d.sources, d.name
        assert all(f == f.strip() for f in d.fields)
    trail = dictionaries.by_name("aws_cloudtrail")
    assert trail is not None
    assert trail.allows("requestParameters.userName")
    assert not trail.allows("CommandLine")


def test_detection_fields_and_missing() -> None:
    detection = {
        "a": {"Image|endswith": "x", "CommandLine": "y"},
        "b": [{"ParentImage": "z"}, "keyword"],
        "c": ["keyword"],
        "condition": "a or b",
    }
    assert sorted(detection_fields(detection)) == ["CommandLine", "Image", "ParentImage"]


def test_sigmahq_usage_and_observed_columns(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "a.yml").write_text(
        "logsource: {product: okta, service: okta}\n"
        "detection: {sel: {eventType: x, displayMessage: y}, condition: sel}\n"
    )
    (rules / "b.yml").write_text(
        "logsource: {product: okta, service: okta}\n"
        "detection: {sel: {eventType: z}, condition: sel}\n"
    )
    (rules / "other.yml").write_text(
        "logsource: {product: aws, service: cloudtrail}\n"
        "detection: {sel: {eventName: x}, condition: sel}\n"
    )
    (rules / "broken.yml").write_text("detection: [unclosed\n")
    (rules / "list.yml").write_text("- 1\n")
    (rules / "nolog.yml").write_text("title: x\n")
    write(tmp_path / "dicts", "okta", GOOD)
    okta = load_dictionaries(tmp_path / "dicts").dictionaries[0]
    usage = sigmahq_field_usage(rules, okta)
    assert usage == Counter({"eventType": 2, "displayMessage": 1})
    assert missing(okta, usage) == ["displayMessage"]
    store = EventStore.open(tmp_path / "events.sqlite")
    try:
        store.connection.execute('CREATE TABLE okta_okta (_row INTEGER, "eventType" TEXT)')
        assert observed_columns(store, "okta_okta") == ["eventType"]
    finally:
        store.close()


def test_sigmahq_usage_skips_oversized_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "a.yml").write_text(
        "logsource: {product: okta, service: okta}\n"
        "detection: {sel: {eventType: x}, condition: sel}\n"
    )
    monkeypatch.setattr("forge.fields.suggest.MAX_RULE_FILE_BYTES", 10)
    write(tmp_path / "dicts", "okta", GOOD)
    okta = load_dictionaries(tmp_path / "dicts").dictionaries[0]
    assert sigmahq_field_usage(rules, okta) == Counter()


def test_reference_page_is_up_to_date() -> None:
    dictionaries = load_dictionaries(REPO / "field_dictionaries")
    committed = (REPO / "docs" / "reference" / "field-dictionaries.md").read_text(encoding="utf-8")
    assert committed == render_reference(dictionaries), (
        "Regenerate: uv run forge fields reference > docs/reference/field-dictionaries.md"
    )
