"""The ``forge`` command-line interface.

Commands print results to stdout and diagnostics to stderr via :mod:`logging`. Every
failure raised as a :class:`~forge.errors.ForgeError` is reported with an actionable
message and a non-zero exit code.

Exit codes:
    0: success.
    1: a check failed (toolchain, Ollama or schema validation).
    2: invalid usage or configuration.
"""

from typing import Annotated

import httpx
import typer

from forge import __version__
from forge.config import ConfigError, Settings, load_settings
from forge.errors import ForgeError
from forge.llm.cache import FileResponseCache
from forge.llm.client import GenerationOptions, OllamaClient
from forge.llm.smoke import run_smoke_check
from forge.logging_config import configure_logging
from forge.toolchain import check_splunk_conversion

EXIT_CHECK_FAILED = 1
EXIT_USAGE = 2

app = typer.Typer(
    name="forge",
    help="Sigma Forge: turn threat reports into validated, tested Sigma detections.",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)
llm_app = typer.Typer(help="Inspect and benchmark the local LLM runtime (Ollama).")
app.add_typer(llm_app, name="llm")


def _settings() -> Settings:
    try:
        settings = load_settings()
    except ConfigError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(EXIT_USAGE) from exc
    configure_logging(settings.log_level, settings.log_format)
    return settings


def _http(settings: Settings) -> httpx.Client:
    return httpx.Client(base_url=str(settings.ollama_url), timeout=settings.llm_timeout_s)


def _client(settings: Settings, http: httpx.Client, *, use_cache: bool) -> OllamaClient:
    cache = FileResponseCache(settings.cache_dir) if use_cache else None
    return OllamaClient(http, cache=cache, max_response_bytes=settings.llm_max_response_bytes)


def _fail(exc: ForgeError) -> typer.Exit:
    typer.echo(f"error: {exc}", err=True)
    return typer.Exit(EXIT_CHECK_FAILED)


@app.command()
def version() -> None:
    """Print the installed Sigma Forge version.

    Example: forge version
    """
    typer.echo(__version__)


@app.command()
def doctor() -> None:
    """Check that the Sigma toolchain and the Ollama server are usable.

    Converts a built-in Sigma rule to Splunk SPL with pySigma, then lists the models
    available on the configured Ollama server and confirms the generation model
    (FORGE_MODEL) and embedding model (FORGE_EMBED_MODEL) are installed.

    Example: forge doctor
    """
    settings = _settings()
    try:
        spl = check_splunk_conversion()
        typer.echo(f"[ok] pySigma Splunk conversion: {spl}")
        with _http(settings) as http:
            models = _client(settings, http, use_cache=False).list_models()
    except ForgeError as exc:
        raise _fail(exc) from exc
    typer.echo(f"[ok] Ollama at {settings.ollama_url}: {len(models)} model(s) installed")
    missing = False
    for role, tag, env in (
        ("generation", settings.model, "FORGE_MODEL"),
        ("embedding", settings.embed_model, "FORGE_EMBED_MODEL"),
    ):
        if _installed(tag, models):
            typer.echo(f"[ok] {role} model {tag!r} is installed")
        else:
            typer.echo(
                f"error: {role} model {tag!r} is not installed; "
                f"run `ollama pull {tag}` or set {env}.",
                err=True,
            )
            missing = True
    if missing:
        raise typer.Exit(EXIT_CHECK_FAILED)


def _installed(tag: str, models: list[str]) -> bool:
    # Ollama reports untagged pulls as "<name>:latest", so "nomic-embed-text" must
    # match "nomic-embed-text:latest" (see "Model names" in Ollama's docs/api.md).
    return tag in models or (":" not in tag and f"{tag}:latest" in models)


@llm_app.command("check")
def llm_check(
    model: Annotated[
        str | None, typer.Option(help="Model tag to test; defaults to FORGE_MODEL.")
    ] = None,
    runs: Annotated[
        int, typer.Option(min=1, max=20, help="Repetitions used to average tokens/sec.")
    ] = 3,
    cached: Annotated[
        bool, typer.Option(help="Allow cached answers (timings are then not measured).")
    ] = False,
) -> None:
    """Verify a model returns JSON-schema output and measure its tokens/sec.

    Sends a small structured-output prompt, validates every answer against a pydantic
    schema and prints the mean generation throughput reported by Ollama.

    Examples:
        forge llm check
        forge llm check --model llama3.1:8b --runs 5
    """
    settings = _settings()
    tag = model or settings.model
    options = GenerationOptions(temperature=settings.temperature, seed=settings.seed)
    try:
        with _http(settings) as http:
            report = run_smoke_check(_client(settings, http, use_cache=cached), tag, runs, options)
    except ForgeError as exc:
        raise _fail(exc) from exc
    answer = report.results[0].value
    typer.echo(
        f"[ok] {tag} returned schema-valid JSON in {runs} run(s): {answer.model_dump_json()}"
    )
    rate = report.mean_tokens_per_second
    typer.echo(f"tokens/sec (mean): {rate:.1f}" if rate is not None else "tokens/sec: n/a")
