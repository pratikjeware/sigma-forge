"""``forge ui``: serve the web UI (M7) on this machine only (ADR 0025).

The UI can fetch reports, call the model, write files and open pull requests with the
user's ``gh`` credentials, and Streamlit has no sign-in, so it is bound to the loopback
address and the address is not an option. Streamlit's usage statistics are turned off
its XSRF protection and CORS checks are set on explicitly, and the toolbar shows no
developer or deploy options.
"""

import importlib.util
import subprocess
import sys
from pathlib import Path
from typing import Annotated, Final

import typer

from forge.cli_support import EXIT_CHECK_FAILED, EXIT_USAGE

APP: Final = Path(__file__).resolve().parent / "ui" / "app.py"
HOST: Final = "127.0.0.1"
DEFAULT_PORT: Final = 8501


def streamlit_command(port: int) -> list[str]:
    """The command that serves the app on ``127.0.0.1:<port>``.

    Example:
        >>> cmd = streamlit_command(8502)
        >>> cmd[1:4], cmd[cmd.index("--server.address") + 1]
        (['-m', 'streamlit', 'run'], '127.0.0.1')
    """
    options = {
        "server.address": HOST,
        "server.port": str(port),
        "server.headless": "true",
        "server.enableXsrfProtection": "true",
        "server.enableCORS": "true",
        "server.fileWatcherType": "none",
        "browser.gatherUsageStats": "false",
        "client.toolbarMode": "minimal",
    }
    flags = [part for key, value in options.items() for part in (f"--{key}", value)]
    return [sys.executable, "-m", "streamlit", "run", str(APP), *flags]


def ui(
    port: Annotated[
        int, typer.Option(min=1024, max=65535, help="Port on 127.0.0.1 to serve the UI on.")
    ] = DEFAULT_PORT,
) -> None:
    """Serve the web UI at http://127.0.0.1:<port> until interrupted (Ctrl+C).

    Paste a report URL, watch the pipeline steps live and inspect each rule: every
    attempt with its diff, findings and dev score, the held-out score, the conversions
    and the test events; write the files, download them or open a pull request. A
    second page browses the runs recorded in FORGE_RUNS_DB. Needs the `ui` extra
    (`uv sync` installs it with the dev group) and the same setup as `forge run`.

    Examples:
        forge ui
        forge ui --port 8600
    """
    if importlib.util.find_spec("streamlit") is None:
        typer.echo(
            "error: the web UI needs Streamlit; install the extra with "
            "`uv sync --extra ui` (or `pip install 'sigma-forge[ui]'`).",
            err=True,
        )
        raise typer.Exit(EXIT_USAGE)
    typer.echo(f"Sigma Forge UI on http://{HOST}:{port} (Ctrl+C to stop)")
    try:
        # A list of arguments (this interpreter and the packaged app), no shell; issue #9.
        done = subprocess.run(streamlit_command(port), check=False)  # noqa: S603
    except KeyboardInterrupt:
        return
    if done.returncode != 0:
        typer.echo(f"error: Streamlit exited with status {done.returncode}", err=True)
        raise typer.Exit(EXIT_CHECK_FAILED)
