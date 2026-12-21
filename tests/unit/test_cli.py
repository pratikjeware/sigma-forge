import json
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from forge import __version__
from forge.cli import app

runner = CliRunner()
BASE = "http://127.0.0.1:11434"
GOOD = '{"technique_id": "T1059.001", "tactic": "execution", "confidence": 0.9}'


def chat(content: str = GOOD) -> dict[str, object]:
    return {
        "model": "qwen2.5:7b-instruct",
        "message": {"content": content},
        "eval_count": 30,
        "eval_duration": 1_000_000_000,
    }


@pytest.fixture
def ollama() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url=BASE, assert_all_called=False) as router:
        yield router


def test_no_args_shows_help() -> None:
    result = runner.invoke(app, [])
    assert "Usage" in result.output
    assert result.exit_code == 2


def test_version() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.output.strip() == __version__


def tags(*names: str) -> dict[str, object]:
    return {"models": [{"name": n} for n in names]}


def test_doctor_ok(ollama: respx.MockRouter) -> None:
    installed = tags("qwen2.5-coder:7b", "llama3.1:8b", "nomic-embed-text:latest")
    ollama.get("/api/tags").respond(json=installed)
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0, result.output
    assert "[ok] pySigma Splunk conversion" in result.output
    assert "generation model 'qwen2.5-coder:7b' is installed" in result.output
    assert "extraction model 'llama3.1:8b' is installed" in result.output
    assert "embedding model 'nomic-embed-text' is installed" in result.output


def test_doctor_missing_models(ollama: respx.MockRouter) -> None:
    ollama.get("/api/tags").respond(json=tags("other:1b"))
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 1
    assert "ollama pull qwen2.5-coder:7b" in result.output
    assert "ollama pull llama3.1:8b" in result.output
    assert "ollama pull nomic-embed-text" in result.output


def test_doctor_explicit_tag_does_not_match_latest(
    ollama: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FORGE_EMBED_MODEL", "nomic-embed-text:v1.5")
    ollama.get("/api/tags").respond(json=tags("qwen2.5:7b-instruct", "nomic-embed-text:latest"))
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 1
    assert "embedding model 'nomic-embed-text:v1.5' is not installed" in result.output


def test_doctor_ollama_down(ollama: respx.MockRouter) -> None:
    ollama.get("/api/tags").mock(side_effect=httpx.ConnectError("refused"))
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 1
    assert "Cannot reach Ollama" in result.output


def test_bad_config_exits_with_usage_code(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORGE_TEMPERATURE", "9")
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 2
    assert "FORGE_TEMPERATURE" in result.output


def test_llm_check_reports_tokens_per_second(ollama: respx.MockRouter) -> None:
    route = ollama.post("/api/chat").respond(json=chat())
    result = runner.invoke(app, ["llm", "check", "--model", "qwen2.5:7b-instruct", "--runs", "2"])
    assert result.exit_code == 0, result.output
    assert "returned schema-valid JSON in 2 run(s)" in result.output
    assert "tokens/sec (mean): 30.0" in result.output
    assert route.call_count == 2
    assert json.loads(route.calls.last.request.content)["model"] == "qwen2.5:7b-instruct"


def test_llm_check_schema_violation_fails(ollama: respx.MockRouter) -> None:
    ollama.post("/api/chat").respond(json=chat('{"technique_id": "execution"}'))
    result = runner.invoke(app, ["llm", "check", "--runs", "1"])
    assert result.exit_code == 1
    assert "does not match schema SmokeAnswer" in result.output


@pytest.mark.parametrize("runs", ["0", "21"])
def test_llm_check_rejects_out_of_range_runs(runs: str) -> None:
    result = runner.invoke(app, ["llm", "check", "--runs", runs])
    assert result.exit_code == 2


def test_llm_check_cached_writes_then_reuses_cache(
    ollama: respx.MockRouter, tmp_path: Path
) -> None:
    route = ollama.post("/api/chat").respond(json=chat())
    first = runner.invoke(app, ["llm", "check", "--runs", "1", "--cached"])
    second = runner.invoke(app, ["llm", "check", "--runs", "1", "--cached"])
    assert (first.exit_code, second.exit_code) == (0, 0)
    assert route.call_count == 1
    assert "tokens/sec: n/a" in second.output
    assert list((tmp_path / ".forge-cache" / "llm").glob("*.json"))
