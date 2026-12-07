"""Helpers shared by the ``forge`` command groups: exit codes, settings and error reporting."""

import typer

from forge.config import ConfigError, Settings, load_settings
from forge.errors import ForgeError
from forge.logging_config import configure_logging

EXIT_CHECK_FAILED = 1
EXIT_USAGE = 2


def load_cli_settings() -> Settings:
    """Load settings and configure logging, exiting with code 2 on invalid configuration."""
    try:
        settings = load_settings()
    except ConfigError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(EXIT_USAGE) from exc
    configure_logging(settings.log_level, settings.log_format)
    return settings


def fail(exc: ForgeError) -> typer.Exit:
    """Print a failure's actionable message and return the exit to raise (code 1)."""
    typer.echo(f"error: {exc}", err=True)
    return typer.Exit(EXIT_CHECK_FAILED)
