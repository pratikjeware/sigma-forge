"""Run the real sigma-cli command against a fixture rule (no network).

This is the executable form of the M0 acceptance check "``sigma convert -t splunk``
works on a Sigma rule". It drives sigma-cli's ``convert`` click command in-process, with the
real plugin discovery and backends; ``scripts/toolchain_smoke.sh`` runs the same
command against pinned SigmaHQ rules in CI.
"""

from pathlib import Path

import pytest
from click.testing import CliRunner
from sigma.cli.convert import convert as sigma_convert

pytestmark = pytest.mark.integration

FIXTURE = Path(__file__).parent.parent / "fixtures" / "proc_creation_certutil_urlcache.yml"


@pytest.mark.parametrize(
    ("target", "pipeline", "expected"),
    [
        ("splunk", "splunk_windows", 'Image="*\\\\certutil.exe" CommandLine="*urlcache*"'),
        ("lucene", "ecs_windows", "process.executable:*\\\\certutil.exe"),
        ("sqlite", None, "Image LIKE '%\\\\certutil.exe' ESCAPE '\\'"),
    ],
)
def test_sigma_convert(target: str, pipeline: str | None, expected: str) -> None:
    pipe_args = ["-p", pipeline] if pipeline else ["--without-pipeline"]
    result = CliRunner().invoke(sigma_convert, ["-t", target, *pipe_args, str(FIXTURE)])
    assert result.exit_code == 0, result.output
    assert expected in result.output


def test_sigma_convert_rejects_unknown_target() -> None:
    result = CliRunner().invoke(sigma_convert, ["-t", "no_such_backend", str(FIXTURE)])
    assert result.exit_code != 0
