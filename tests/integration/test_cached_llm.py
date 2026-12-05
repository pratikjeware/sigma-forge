"""Cached-response integration test: ``forge llm check --cached`` with no server.

The cache entry is synthetic (written by the test, clearly not a recorded model
answer). It proves the deterministic cache path that ``forge bench --cached`` will
rely on works end to end through the real CLI, settings and file cache, without
any network access. The Ollama URL points at a closed loopback port so an accidental
cache miss fails loudly instead of reaching a real server.
"""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from forge.cli import app
from forge.llm.cache import CachedResponse, FileResponseCache, cache_key
from forge.llm.client import ChatMessage
from forge.llm.smoke import SMOKE_PROMPT, SmokeAnswer

pytestmark = pytest.mark.integration

MODEL = "synthetic:0b"


def test_llm_check_served_entirely_from_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv("FORGE_CACHE_DIR", str(cache_dir))
    monkeypatch.setenv("FORGE_OLLAMA_URL", "http://127.0.0.1:9")
    payload: dict[str, object] = {
        "model": MODEL,
        "messages": [ChatMessage(role="user", content=SMOKE_PROMPT).model_dump()],
        "format": SmokeAnswer.model_json_schema(),
        "options": {"temperature": 0.0, "seed": 42},
        "stream": False,
    }
    FileResponseCache(cache_dir).put(
        cache_key(MODEL, payload),
        CachedResponse(
            model=MODEL,
            content='{"technique_id": "T1059.001", "tactic": "execution", "confidence": 1.0}',
            eval_count=0,
            eval_duration_ns=0,
        ),
    )
    result = CliRunner().invoke(app, ["llm", "check", "--model", MODEL, "--runs", "2", "--cached"])
    assert result.exit_code == 0, result.output
    assert '"technique_id":"T1059.001"' in result.output


def test_cache_miss_without_server_fails_loudly(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("FORGE_CACHE_DIR", str(tmp_path / "empty"))
    monkeypatch.setenv("FORGE_OLLAMA_URL", "http://127.0.0.1:9")
    result = CliRunner().invoke(app, ["llm", "check", "--model", MODEL, "--runs", "1", "--cached"])
    assert result.exit_code == 1
    assert "Cannot reach Ollama" in result.output
