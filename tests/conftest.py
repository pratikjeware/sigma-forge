"""Shared fixtures: isolate every test from the developer's real environment."""

import os
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Clear FORGE_* variables and run each test in an empty working directory.

    Running in ``tmp_path`` means a developer's ``.env`` can never leak into tests,
    and the default cache directory lands in a throwaway location.
    """
    for name in [n for n in os.environ if n.startswith("FORGE_")]:
        monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)
