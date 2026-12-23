import json
from pathlib import Path, PurePosixPath

import pytest

from forge.output.emit import EmitError, emit, plan_paths, slug
from forge.output.report import fenced, inline, rule_report, run_summary
from forge.output.samples import sample_tests
from forge.score import Score
from tests.detection_factories import timed_store
from tests.output_factories import RULE_ID, record, run_record
from tests.rule_factories import rule_yaml

OTHER_ID = "11111111-2222-4333-8444-555555555555"


def test_samples_positive_and_negative(tmp_path: Path) -> None:
    store = timed_store(tmp_path)
    tests = sample_tests(store, rule_yaml(), "windows_sysmon", "whoami")
    assert len(tests.positive) == 4
    assert all("/priv" in str(e["CommandLine"]) for e in tests.positive)
    lines = [str(e["CommandLine"]) for e in tests.negative]
    # Same-dataset background first, then the table's other benign events.
    assert lines == [
        "notepad.exe late.txt",
        "notepad.exe early.txt",
        "notepad.exe a.txt",
        "whoami /user",
    ]
    assert tests.note is None


def test_samples_without_dataset_table_or_matches(tmp_path: Path) -> None:
    store = timed_store(tmp_path)
    untested = sample_tests(store, rule_yaml(), "windows_sysmon", None)
    assert untested.positive == ()
    assert "no labelled dataset" in (untested.note or "")
    nothing = sample_tests(store, rule_yaml(), None, None)
    assert nothing.negative == ()
    assert "no events of this log source" in (nothing.note or "")
    broad = rule_yaml(
        detection="    selection:\n        Image|contains: 'exe'\n    condition: selection\n"
    )
    all_match = sample_tests(store, broad, "windows_sysmon", "whoami")
    assert "every benign event" in (all_match.note or "")
    nothing_detection = (
        "    selection:\n        CommandLine|contains: 'zz'\n    condition: selection\n"
    )
    narrow = rule_yaml(detection=nothing_detection)
    missing = sample_tests(store, narrow, "windows_sysmon", "whoami")
    assert "matches no malicious event of whoami" in (missing.note or "")
    keywords = rule_yaml(detection="    keywords:\n        - whoami\n    condition: keywords\n")
    broken = sample_tests(store, keywords, "windows_sysmon", "whoami")
    assert "cannot run" in (broken.note or "")


def test_samples_skip_oversized_events(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("forge.output.samples.MAX_EVENT_BYTES", 10)
    tests = sample_tests(timed_store(tmp_path), rule_yaml(), "windows_sysmon", "whoami")
    assert tests.positive == ()


def test_samples_are_bounded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("forge.output.samples.MAX_TEST_EVENTS", 1)
    broad = rule_yaml(
        detection="    selection:\n        Image|contains: 'whoami'\n    condition: selection\n"
    )
    tests = sample_tests(timed_store(tmp_path), broad, "windows_sysmon", None)
    assert len(tests.negative) == 1


def test_slug_and_paths(tmp_path: Path) -> None:
    assert slug("  ") == "rule"
    assert slug("A/B", "-") == "a-b"
    paths = plan_paths(tmp_path, record(), set())
    assert paths.rule == PurePosixPath("rules/discovery/whoami_privilege_listing.yml")
    assert paths.positive == PurePosixPath(f"tests/{RULE_ID}/positive.json")
    assert paths.report == PurePosixPath(f"reports/{RULE_ID}.md")
    clash = plan_paths(tmp_path, record(OTHER_ID), {paths.rule})
    assert clash.rule.name == "whoami_privilege_listing_11111111.yml"
    with pytest.raises(EmitError, match="not a UUID"):
        plan_paths(tmp_path, record("../../x"), set())


def test_emit_writes_the_layout_and_never_overwrites(tmp_path: Path) -> None:
    out = tmp_path / "out"
    existing = out / "rules" / "discovery" / "whoami_privilege_listing.yml"
    existing.parent.mkdir(parents=True)
    existing.write_text("human rule\n")
    result = emit(out, run_record(record(), record(OTHER_ID)))
    assert existing.read_text() == "human rule\n"
    rules = sorted(p.name for p in existing.parent.iterdir())
    assert rules == [
        "whoami_privilege_listing.yml",
        "whoami_privilege_listing_0f1c8a10.yml",
        "whoami_privilege_listing_11111111.yml",
    ]
    positive = json.loads((out / "tests" / RULE_ID / "positive.json").read_text())
    assert positive["expect"] == "match"
    assert positive["events"] == [{"Image": "C:\\whoami.exe"}]
    negative = json.loads((out / "tests" / RULE_ID / "negative.json").read_text())
    assert negative["expect"] == "no_match"
    assert result.summary == PurePosixPath(
        "reports/run-20261220T073000Z-https-reports-example-test-advisories-aa.md"
    )
    files = result.files()
    assert len(files) == 9
    assert all(f.is_file() for f in files)
    assert (out / result.summary).read_text() == result.summary_text


def test_emit_reports_write_errors(tmp_path: Path) -> None:
    blocker = tmp_path / "out"
    blocker.write_text("a file, not a directory")
    with pytest.raises(EmitError, match="Cannot write the output"):
        emit(blocker, run_record())


def test_inline_and_fenced_neutralise_untrusted_text() -> None:
    assert inline("a\n\nb   c") == "a b c"
    assert inline("x" * 10, limit=5) == "xxxx…"
    assert inline("<img src=x onerror=alert(1)>").startswith("\\<img")
    assert fenced("````", "kql").startswith("`````kql\n")


def test_rule_report_and_summary() -> None:
    rec = record()
    paths = plan_paths(Path("/nonexistent"), rec, set())
    run = run_record(rec)
    text = rule_report(rec, paths, run)
    assert text.startswith("# Whoami Privilege Listing\n")
    assert "- Rule: [`rules/discovery/whoami_privilege_listing.yml`]" in text
    assert "(../rules/discovery/whoami_privilege_listing.yml)" in text
    assert "> ran whoami /priv" in text
    assert "| held-out | 2 | 3 | 1 | 1 | 1 | 0.500 | 0.500 | 0.500 | 3333.333 |" in text
    assert "- warning: ioc.only: example warning" in text
    assert "```spl\nImage=" in text
    assert "Unsupported: no" in text
    assert "```yaml\ntitle: Whoami" in text
    summary = run_summary(run, {rec.rule_id: paths})
    assert "| T1033 | Whoami Privilege Listing (`rules/discovery/" in summary
    assert "| 0.500 | 0.500 | 0.500 | 3333.333 | 0 / 1 | SPL ok, KQL n/a |" in summary
    assert "- T1059 (execution): no field dictionary" in summary


def test_rule_report_says_when_conditions_were_removed() -> None:
    kept, pruned = record(), record().model_copy(update={"pruned": True})
    paths = plan_paths(Path("/nonexistent"), kept, set())
    assert "were removed from the model's draft" in rule_report(pruned, paths, run_record(pruned))
    assert "were removed" not in rule_report(kept, paths, run_record(kept))


def test_report_for_untested_and_unrunnable_rules() -> None:
    untested = record().model_copy(update={"dataset_id": None, "held_out": None, "dev": None})
    paths = plan_paths(Path("/nonexistent"), untested, set())
    text = rule_report(untested, paths, run_record(untested))
    assert "Not tested: no labelled dataset records this behaviour of T1033" in text
    summary = run_summary(run_record(untested), {untested.rule_id: paths})
    assert "| none | n/a | n/a | n/a | n/a |" in summary
    broken = record().model_copy(update={"held_out": None})
    assert "| held-out | could not run |" in rule_report(broken, paths, run_record(broken))
    clean = record().model_copy(update={"held_out": Score.from_counts(0, 0, 0, 0)})
    assert "| held-out | 0 | 0 | 0 | 0 | 0 | n/a | n/a | n/a | n/a |" in rule_report(
        clean, paths, run_record(clean)
    )
