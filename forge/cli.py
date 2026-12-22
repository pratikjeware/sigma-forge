"""The ``forge`` command-line interface.

Commands print results to stdout and diagnostics to stderr via :mod:`logging`. Every
failure raised as a :class:`~forge.errors.ForgeError` is reported with an actionable
message and a non-zero exit code.

Exit codes:
    0: success.
    1: a check failed (toolchain, Ollama, schema validation, download, load or execution).
    2: invalid usage or configuration.
"""

from typing import Annotated

import httpx
import typer

from forge import __version__
from forge.cli_bench import bench_ablation, bench_main, bench_prompts, bench_report
from forge.cli_datasets import datasets_app, execute
from forge.cli_detection import bench_detection, bench_reference, score
from forge.cli_extract import attack_app, bench_app, extract
from forge.cli_generate import bench_generation, fields_app, generate, sigma_app, validate
from forge.cli_run import convert, run
from forge.cli_support import EXIT_CHECK_FAILED, fail, load_cli_settings
from forge.cli_ui import ui
from forge.config import Settings
from forge.errors import ForgeError
from forge.llm.cache import FileResponseCache
from forge.llm.client import GenerationOptions, OllamaClient
from forge.llm.smoke import run_smoke_check
from forge.toolchain import check_splunk_conversion

app = typer.Typer(
    name="forge",
    help="Sigma Forge: turn threat reports into validated, tested Sigma detections.",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)
llm_app = typer.Typer(help="Inspect and benchmark the local LLM runtime (Ollama).")
app.add_typer(llm_app, name="llm")
app.add_typer(datasets_app, name="datasets")
app.command()(execute)
app.add_typer(attack_app, name="attack")
app.add_typer(bench_app, name="bench")
app.command()(extract)
app.add_typer(sigma_app, name="sigma")
app.add_typer(fields_app, name="fields")
app.command()(validate)
app.command()(generate)
bench_app.command("generation")(bench_generation)
app.command()(score)
bench_app.command("detection")(bench_detection)
bench_app.command("reference")(bench_reference)
bench_app.command("ablation")(bench_ablation)
bench_app.command("report")(bench_report)
bench_app.command("prompts")(bench_prompts)
bench_app.callback(invoke_without_command=True)(bench_main)
app.command()(convert)
app.command()(run)
app.command()(ui)


def _http(settings: Settings) -> httpx.Client:
    return httpx.Client(base_url=str(settings.ollama_url), timeout=settings.llm_timeout_s)


def _client(settings: Settings, http: httpx.Client, *, use_cache: bool) -> OllamaClient:
    cache = FileResponseCache(settings.cache_dir) if use_cache else None
    return OllamaClient(http, cache=cache, max_response_bytes=settings.llm_max_response_bytes)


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
    (FORGE_MODEL), extraction model (FORGE_EXTRACT_MODEL) and embedding model
    (FORGE_EMBED_MODEL) are installed.

    Example: forge doctor
    """
    settings = load_cli_settings()
    try:
        spl = check_splunk_conversion()
        typer.echo(f"[ok] pySigma Splunk conversion: {spl}")
        with _http(settings) as http:
            models = _client(settings, http, use_cache=False).list_models()
    except ForgeError as exc:
        raise fail(exc) from exc
    typer.echo(f"[ok] Ollama at {settings.ollama_url}: {len(models)} model(s) installed")
    missing = False
    for role, tag, env in (
        ("generation", settings.model, "FORGE_MODEL"),
        ("extraction", settings.extract_model, "FORGE_EXTRACT_MODEL"),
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
    settings = load_cli_settings()
    tag = model or settings.model
    options = GenerationOptions(temperature=settings.temperature, seed=settings.seed)
    try:
        with _http(settings) as http:
            report = run_smoke_check(_client(settings, http, use_cache=cached), tag, runs, options)
    except ForgeError as exc:
        raise fail(exc) from exc
    answer = report.results[0].value
    typer.echo(
        f"[ok] {tag} returned schema-valid JSON in {runs} run(s): {answer.model_dump_json()}"
    )
    rate = report.mean_tokens_per_second
    typer.echo(f"tokens/sec (mean): {rate:.1f}" if rate is not None else "tokens/sec: n/a")
