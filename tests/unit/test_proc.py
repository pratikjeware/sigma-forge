import sys

import pytest

from forge import proc
from forge.proc import CommandError, find_program, run_command


def test_run_command_returns_status_and_output() -> None:
    done = run_command(
        [sys.executable, "-c", "import sys; print(sys.stdin.read().upper()); sys.exit(3)"],
        stdin="abc",
    )
    assert done.returncode == 3
    assert not done.ok
    assert done.stdout == "ABC\n"


def test_run_command_times_out() -> None:
    with pytest.raises(CommandError, match=r"did not finish within 0\.2 seconds"):
        run_command([sys.executable, "-c", "import time; time.sleep(5)"], timeout_s=0.2)


def test_run_command_cannot_start() -> None:
    with pytest.raises(CommandError, match="Cannot run `missing-program`"):
        run_command(["/nonexistent/missing-program"])


def test_run_command_bounds_output(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(proc, "MAX_OUTPUT_CHARS", 10)
    with pytest.raises(CommandError, match="more than 10 characters"):
        run_command([sys.executable, "-c", "print('x' * 50)"])


def test_find_program() -> None:
    assert find_program("python3").endswith("python3")
    with pytest.raises(CommandError, match="not installed"):
        find_program("forge-no-such-program")
