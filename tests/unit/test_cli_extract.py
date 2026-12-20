import hashlib
import json
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import respx
import yaml
from typer.testing import CliRunner

from forge.cli import app
from forge.cli_extract import _slug
from tests.attack_factories import write_bundle

runner = CliRunner()
OLLAMA = "http://127.0.0.1:11434"
REPORT_URL = "https://reports.example.test/advisory.md"
REPORT = b"# Advisory\n\nThe actors ran whoami /all to list their privileges."
KEYWORDS = ("powershell", "whoami", "disable", "scan", "command")


def fake_embeddings(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content)
    vectors = [[float(t.lower().count(k)) for k in KEYWORDS] + [0.1] for t in body["input"]]
    return httpx.Response(200, json={"model": body["model"], "embeddings": vectors})


BEHAVIOURS = {
    "behaviours": [
        {
            "behaviour": "Listed privileges with whoami.",
            "evidence_quote": "The actors ran whoami /all to list their privileges.",
            "platform": "windows",
            "suggested_logsource": {"product": "windows", "category": "process_creation"},
            "observables": [{"type": "command_line", "value": "whoami /all"}],
            "technique_hint": "",
        }
    ]
}
MAPPINGS = {
    "techniques": [
        {"technique_id": "T1033", "tactic": "discovery", "confidence": 0.9},
        {"technique_id": "T4242", "tactic": "discovery", "confidence": 0.5},
    ]
}


def fake_chat(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content)
    step_one = "behaviours" in body["format"]["properties"]
    answer = BEHAVIOURS if step_one else MAPPINGS
    message = {"content": json.dumps(answer)}
    return httpx.Response(
        200, json={"model": "m", "message": message, "eval_count": 1, "eval_duration": 1}
    )


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    write_bundle(tmp_path / "attack" / "bundle.json")
    monkeypatch.setenv("FORGE_ATTACK_BUNDLE", str(tmp_path / "attack" / "bundle.json"))
    monkeypatch.setenv("FORGE_ATTACK_INDEX", str(tmp_path / "attack" / "index.npz"))
    monkeypatch.setenv("FORGE_CACHE_DIR", str(tmp_path / "llm"))
    monkeypatch.setenv("FORGE_REPORTS_CACHE_DIR", str(tmp_path / "reports"))
    return tmp_path


@pytest.fixture
def mocks() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as router:
        router.post(f"{OLLAMA}/api/embed").mock(side_effect=fake_embeddings)
        router.post(f"{OLLAMA}/api/chat").mock(side_effect=fake_chat)
        router.get(REPORT_URL).respond(
            200, content=REPORT, headers={"content-type": "text/markdown"}
        )
        yield router


def test_index_then_extract_from_url(env: Path, mocks: respx.MockRouter) -> None:
    indexed = runner.invoke(app, ["attack", "index"])
    assert indexed.exit_code == 0, indexed.output
    assert "indexed 5 techniques" in indexed.output
    result = runner.invoke(app, ["extract", REPORT_URL, "--model", "m"])
    assert result.exit_code == 0, result.output
    assert "T1033" in result.output
    assert (
        "1 TTPs from 1 behaviours in 1 chunks; 1 rejected by validation (0 unusable"
        in result.output
    )
    as_json = runner.invoke(app, ["extract", REPORT_URL, "--json"])
    payload = json.loads(as_json.stdout)
    assert payload[0]["technique_id"] == "T1033"
    assert payload[0]["chunks"] == [0]


def test_extract_without_index_fails_with_hint(env: Path, mocks: respx.MockRouter) -> None:
    result = runner.invoke(app, ["extract", REPORT_URL])
    assert result.exit_code == 1
    assert "forge attack index" in result.output


def test_extract_rejects_bad_source(env: Path) -> None:
    result = runner.invoke(app, ["extract", "ftp://example.test/r"])
    assert result.exit_code == 1
    assert "only http and https" in result.output


def test_attack_download_reports_present_bundle(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("forge.cli_extract.ensure_bundle", lambda *_: False)
    result = runner.invoke(app, ["attack", "download"])
    assert result.exit_code == 0, result.output
    assert "ATT&CK 99.1 present" in result.output
    assert "5 active techniques" in result.output


def test_attack_download_failure(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORGE_ATTACK_BUNDLE", str(env / "missing.json"))
    monkeypatch.setattr("forge.cli_extract.ensure_bundle", lambda *_: True)
    result = runner.invoke(app, ["attack", "download"])
    assert result.exit_code == 1


def test_attack_index_without_bundle(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORGE_ATTACK_BUNDLE", str(env / "missing.json"))
    assert runner.invoke(app, ["attack", "index"]).exit_code == 1


def test_bench_extraction_end_to_end(
    env: Path, mocks: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    snapshot = "https://web.archive.org/web/20260101000000id_/https://reports.example.test/a"
    mocks.get(snapshot).respond(200, content=REPORT)
    gold = env / "gold.yaml"
    gold.write_text(
        yaml.safe_dump(
            {
                "attack_version": "99.1",
                "reports": [
                    {
                        "id": "aa00-001a",
                        "title": "T",
                        "publisher": "P",
                        "url": "https://reports.example.test/a.md",
                        "snapshot": snapshot,
                        "sha256": hashlib.sha256(REPORT).hexdigest(),
                        "split": "dev",
                        "techniques": ["T1033", "T1059.001"],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("FORGE_GOLD_TTPS", str(gold))
    assert runner.invoke(app, ["attack", "index"]).exit_code == 0
    out = env / "result.json"
    result = runner.invoke(app, ["bench", "extraction", "--out", str(out), "--model", "m"])
    assert result.exit_code == 0, result.output
    assert "aa00-001a  dev  chunks=1" in result.output
    data = json.loads(out.read_text())
    assert data["overall"]["technique_micro"]["tp"] == 1
    assert data["reports"][0]["rejections"] == {"unknown technique id": 1}

    calls = mocks.calls.call_count
    cached = ["bench", "extraction", "--out", str(out), "--model", "m", "--cached"]
    reproduced = runner.invoke(app, cached)
    assert reproduced.exit_code == 0, reproduced.output
    assert f"[ok] reproduced {out}" in reproduced.stdout
    assert mocks.calls.call_count == calls
    assert json.loads(out.read_text()) == data

    data["overall"]["technique_micro"]["tp"] = 2
    out.write_text(json.dumps(data), encoding="utf-8")
    differs = runner.invoke(app, cached)
    assert differs.exit_code == 1
    assert "does not reproduce" in differs.output

    missing = runner.invoke(app, [*cached[:3], str(env / "none.json"), *cached[4:]])
    assert missing.exit_code == 1
    assert "Cannot read the committed result" in missing.output

    other_model = runner.invoke(app, [*cached[:5], "m2", "--cached"])
    assert other_model.exit_code == 1
    assert "No cached answer for model 'm2'" in other_model.output


def test_bench_extraction_unknown_report(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    gold = Path(__file__).parents[2] / "bench" / "gold" / "ttps.yaml"
    monkeypatch.setenv("FORGE_GOLD_TTPS", str(gold))
    result = runner.invoke(app, ["bench", "extraction", "--only", "nope"])
    assert result.exit_code == 1
    assert "Unknown gold report id" in result.output


def test_slug() -> None:
    assert _slug("qwen2.5:7b-instruct") == "qwen2.5-7b-instruct"
