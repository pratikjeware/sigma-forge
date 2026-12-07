from pathlib import Path

import pytest

from forge.config import ConfigError, LogFormat, LogLevel, Settings, load_settings


def test_defaults_are_safe() -> None:
    settings = load_settings()
    assert str(settings.ollama_url) == "http://127.0.0.1:11434/"
    assert settings.temperature == 0.0
    assert settings.log_format is LogFormat.TEXT
    assert settings.log_level is LogLevel.INFO


def test_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORGE_MODEL", "llama3.1:8b")
    monkeypatch.setenv("FORGE_LOG_FORMAT", "json")
    monkeypatch.setenv("FORGE_LLM_TIMEOUT_S", "12.5")
    settings = load_settings()
    assert settings.model == "llama3.1:8b"
    assert settings.log_format is LogFormat.JSON
    assert settings.llm_timeout_s == 12.5


def test_dataset_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    defaults = load_settings()
    assert defaults.datasets_manifest == Path("datasets/manifest.yaml")
    assert defaults.events_db == Path(".forge-cache/events.sqlite")
    monkeypatch.setenv("FORGE_DATASETS_DIR", "/data/attack")
    monkeypatch.setenv("FORGE_SIGMA_RULES_DIR", "/src/sigma/rules")
    monkeypatch.setenv("FORGE_DATASET_TIMEOUT_S", "30")
    settings = load_settings()
    assert settings.datasets_dir == Path("/data/attack")
    assert settings.sigma_rules_dir == Path("/src/sigma/rules")
    assert settings.dataset_timeout_s == 30.0
    monkeypatch.setenv("FORGE_DATASET_TIMEOUT_S", "3601")
    with pytest.raises(ConfigError, match="FORGE_DATASET_TIMEOUT_S"):
        load_settings()


def test_dotenv_file_is_read(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("FORGE_SEED=7\n", encoding="utf-8")
    assert load_settings().seed == 7


def test_dotenv_keys_for_other_tools_are_ignored(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("OTHER_TOOL_TOKEN=x\nFORGE_SEED=3\n", encoding="utf-8")
    assert load_settings().seed == 3


def test_environment_beats_dotenv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / ".env").write_text("FORGE_SEED=7\n", encoding="utf-8")
    monkeypatch.setenv("FORGE_SEED", "8")
    assert load_settings().seed == 8


def test_invalid_values_raise_config_error_naming_every_field(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FORGE_TEMPERATURE", "5")
    monkeypatch.setenv("FORGE_OLLAMA_URL", "not a url")
    with pytest.raises(ConfigError) as info:
        load_settings()
    message = str(info.value)
    assert "FORGE_TEMPERATURE" in message
    assert "FORGE_OLLAMA_URL" in message


@pytest.mark.parametrize("value", ["0", "-1"])
def test_timeout_must_be_positive(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("FORGE_LLM_TIMEOUT_S", value)
    with pytest.raises(ConfigError, match="FORGE_LLM_TIMEOUT_S"):
        load_settings()


def test_settings_are_frozen_and_hashable() -> None:
    # Frozen pydantic models are hashable; mutable ones raise TypeError here.
    assert hash(Settings()) == hash(Settings())
