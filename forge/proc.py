"""Run external programs (git, gh, the KQL sidecar) with fixed argument lists.

Sigma Forge starts short-lived programs in exactly two places: the KQL conversion sidecar
(:mod:`forge.convert.kusto`, ADR 0020) and the pull request workflow
(:mod:`forge.output.pr`, ADR 0021). Both go through :func:`run_command`, so every
call has the same guarantees:

* the program is an absolute path resolved once (:func:`find_program`), never a shell
  command line; arguments are a list and no shell is involved;
* each call has a timeout, and its captured output is bounded;
* a failure to start, a timeout or an oversized answer raises :class:`CommandError`;
  a non-zero exit is returned to the caller, which decides what it means.

Callers depend on the :class:`CommandRunner` protocol, so tests inject a fake.

The one long-running program, the web UI server started by ``forge ui``
(:mod:`forge.cli_ui`, ADR 0025), runs in the foreground until interrupted, so it has no
timeout and its output goes to the terminal; it is also a fixed argument list with no
shell (this interpreter, ``-m streamlit`` and the packaged app).
"""

import shutil
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol

from forge.errors import ForgeError

MAX_OUTPUT_CHARS: Final = 4 * 1024 * 1024


class CommandError(ForgeError):
    """A program could not be found, started, finished in time or answered too much."""


@dataclass(frozen=True, slots=True)
class CommandResult:
    """What a finished program returned.

    Attributes:
        returncode: The exit status.
        stdout: Standard output (text).
        stderr: Standard error (text).
    """

    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        """Whether the program exited with status 0."""
        return self.returncode == 0


class CommandRunner(Protocol):
    """Runs one program to completion (:func:`run_command` satisfies it)."""

    def __call__(
        self,
        args: Sequence[str],
        *,
        cwd: Path | None = None,
        stdin: str | None = None,
        timeout_s: float = 60.0,
    ) -> CommandResult:
        """Run ``args`` and return its result."""
        ...


def find_program(name: str) -> str:
    """The absolute path of ``name`` on ``PATH``.

    Raises:
        CommandError: If it is not installed.
    """
    path = shutil.which(name)
    if path is None:
        msg = f"`{name}` is not installed or not on PATH"
        raise CommandError(msg)
    return path


def run_command(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    stdin: str | None = None,
    timeout_s: float = 60.0,
) -> CommandResult:
    r"""Run a program with a fixed argument list and capture its text output.

    Args:
        args: The program (an absolute path) and its arguments.
        cwd: Working directory.
        stdin: Text sent to standard input, if any.
        timeout_s: Seconds before the program is killed.

    Returns:
        Its exit status and output.

    Raises:
        CommandError: If it cannot start, times out or writes more than
            ``MAX_OUTPUT_CHARS`` characters.

    Example:
        >>> import sys
        >>> run_command([sys.executable, "-c", "print('hi')"]).stdout
        'hi\n'
    """
    try:
        # A list of arguments with an absolute program path and no shell; see issue #9.
        done = subprocess.run(  # noqa: S603
            list(args),
            cwd=cwd,
            input=stdin,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        msg = f"`{Path(args[0]).name}` did not finish within {timeout_s:g} seconds"
        raise CommandError(msg) from exc
    except OSError as exc:
        msg = f"Cannot run `{Path(args[0]).name}`: {exc}"
        raise CommandError(msg) from exc
    if len(done.stdout) + len(done.stderr) > MAX_OUTPUT_CHARS:
        msg = f"`{Path(args[0]).name}` wrote more than {MAX_OUTPUT_CHARS} characters"
        raise CommandError(msg)
    return CommandResult(done.returncode, done.stdout, done.stderr)
