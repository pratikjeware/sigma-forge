from collections.abc import Iterator
from pathlib import Path

import pytest
import respx
from typer.testing import CliRunner

from forge.cli import app
from forge.datasets.manifest import DatasetEntry
from tests.factories import COMMIT, WHOAMI_RULE, entry, manifest_yaml, sysmon_lines, write

runner = CliRunner()
MEDIA = f"https://media.githubusercontent.com/media/splunk/attack_data/{COMMIT}"
CONTENT = ("\n".join(sysmon_lines()) + "\n").encode()
BENIGN = ("\n".join(sysmon_lines()[2:]) + "\n").encode()


@pytest.fixture
def entries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[DatasetEntry]:
    ds = [
        entry("whoami", CONTENT, reference_rule="windows/whoami.yml"),
        entry("background", BENIGN),
    ]
    write(tmp_path / "manifest.yaml", manifest_yaml(ds))
    write(tmp_path / "rules" / "windows" / "whoami.yml", WHOAMI_RULE)
    monkeypatch.setenv("FORGE_DATASETS_MANIFEST", str(tmp_path / "manifest.yaml"))
    monkeypatch.setenv("FORGE_DATASETS_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("FORGE_EVENTS_DB", str(tmp_path / "events.sqlite"))
    monkeypatch.setenv("FORGE_SIGMA_RULES_DIR", str(tmp_path / "rules"))
    return ds


@pytest.fixture
def media(entries: list[DatasetEntry]) -> Iterator[respx.MockRouter]:
    with respx.mock(base_url=MEDIA, assert_all_called=False) as router:
        router.get(f"/{entries[0].path}").respond(content=CONTENT)
        router.get(f"/{entries[1].path}").respond(content=BENIGN)
        yield router


def run(*args: str) -> tuple[int, str]:
    result = runner.invoke(app, list(args))
    return result.exit_code, result.output


def download_and_load() -> None:
    assert run("datasets", "download")[0] == 0
    assert run("datasets", "load")[0] == 0


def test_download_then_present(media: respx.MockRouter, tmp_path: Path) -> None:
    code, out = run("datasets", "download")
    assert code == 0, out
    assert "[ok] whoami: downloaded" in out
    assert "2 dataset(s) ready" in out
    assert (tmp_path / "data" / "whoami.log").read_bytes() == CONTENT
    code, out = run("datasets", "download", "--only", "whoami")
    assert "[ok] whoami: present" in out
    assert "1 dataset(s) ready" in out


def test_download_checksum_mismatch_fails(
    media: respx.MockRouter, entries: list[DatasetEntry]
) -> None:
    media.get(f"/{entries[0].path}").respond(content=b"tampered")
    code, out = run("datasets", "download", "--only", "whoami")
    assert code == 1
    assert "error:" in out


def test_unknown_dataset_id(media: respx.MockRouter) -> None:
    code, out = run("datasets", "download", "--only", "nope")
    assert code == 1
    assert "nope" in out


def test_missing_manifest(entries: list[DatasetEntry], tmp_path: Path) -> None:
    (tmp_path / "manifest.yaml").unlink()
    code, out = run("datasets", "load")
    assert code == 1
    assert "error:" in out


def test_invalid_settings_exit_2(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORGE_DATASET_TIMEOUT_S", "-1")
    code, out = run("datasets", "download")
    assert code == 2
    assert "error:" in out


def test_load_then_unchanged(media: respx.MockRouter) -> None:
    run("datasets", "download")
    code, out = run("datasets", "load")
    assert code == 0, out
    assert "[ok] whoami: 4 events, 2 malicious -> windows_sysmon (loaded)" in out
    code, out = run("datasets", "load", "--only", "whoami")
    assert "(unchanged)" in out


def test_load_before_download_fails(entries: list[DatasetEntry]) -> None:
    code, out = run("datasets", "load")
    assert code == 1
    assert "Cannot load dataset whoami" in out


def test_verify(media: respx.MockRouter) -> None:
    download_and_load()
    code, out = run("datasets", "verify")
    assert code == 0, out
    assert "[ok] whoami: recall 1.00 (2/2), fp in file 0, benign matches elsewhere 0/2" in out
    assert "1/1 reference rules reach recall >= 0.9" in out


def test_verify_reports_misses_without_failing(media: respx.MockRouter, tmp_path: Path) -> None:
    download_and_load()
    write(tmp_path / "rules" / "windows" / "whoami.yml", WHOAMI_RULE.replace("/priv", "/all"))
    code, out = run("datasets", "verify", "--min-recall", "0.5")
    assert code == 0, out
    assert "[--] whoami: recall 0.00 (0/2)" in out
    assert "0/1 reference rules reach recall >= 0.5" in out


def test_verify_missing_rule_file(media: respx.MockRouter, tmp_path: Path) -> None:
    download_and_load()
    (tmp_path / "rules" / "windows" / "whoami.yml").unlink()
    code, out = run("datasets", "verify")
    assert code == 1
    assert "Cannot read rule file" in out


def test_execute_counts_per_dataset(media: respx.MockRouter, tmp_path: Path) -> None:
    download_and_load()
    code, out = run("execute", str(tmp_path / "rules" / "windows" / "whoami.yml"))
    assert code == 0, out
    assert "Whoami Privilege Discovery (test): 2 match(es) in windows_sysmon" in out
    assert "  whoami: 2" in out


def test_execute_with_dataset(media: respx.MockRouter, tmp_path: Path) -> None:
    download_and_load()
    rule = str(tmp_path / "rules" / "windows" / "whoami.yml")
    code, out = run("execute", rule, "--dataset", "whoami")
    assert code == 0, out
    assert "[ok] whoami: recall 1.00 (2/2)" in out
    code, out = run("execute", rule, "--dataset", "background")
    assert "[--] background: recall n/a (0/0)" in out


def test_execute_errors(
    entries: list[DatasetEntry], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out = run("execute", str(tmp_path / "missing.yml"))
    assert (code, "Cannot read rule file" in out) == (1, True)
    bad = write(tmp_path / "bad.yml", "title: [unterminated")
    code, out = run("execute", str(bad))
    assert (code, "cannot convert" in out) == (1, True)
    monkeypatch.setattr("forge.cli_datasets.MAX_RULE_BYTES", 10)
    code, out = run("execute", str(tmp_path / "rules" / "windows" / "whoami.yml"))
    assert (code, "larger than 10 bytes" in out) == (1, True)


def test_execute_rejects_non_utf8(entries: list[DatasetEntry], tmp_path: Path) -> None:
    path = tmp_path / "latin1.yml"
    path.write_bytes(b"title: caf\xe9\n")
    code, out = run("execute", str(path))
    assert code == 1
    assert "Cannot read rule file" in out
