"""Typed runtime settings for Sigma Forge.

Settings are read from environment variables prefixed with ``FORGE_`` and, optionally,
from a git-ignored ``.env`` file in the working directory. Defaults are deliberately
safe: the LLM endpoint is the local loopback Ollama server, timeouts and response sizes
are bounded, and evaluation calls run at temperature 0.

Example:
    >>> from forge.config import Settings
    >>> s = Settings(ollama_url="http://127.0.0.1:11434")
    >>> (s.model, s.extract_model)
    ('qwen2.5-coder:7b', 'llama3.1:8b')
"""

from enum import StrEnum
from pathlib import Path
from typing import Annotated

from pydantic import Field, HttpUrl, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

from forge.errors import ForgeError


class ConfigError(ForgeError):
    """Raised when settings cannot be loaded or fail validation."""


class LogFormat(StrEnum):
    """Supported log output formats."""

    TEXT = "text"
    JSON = "json"


class LogLevel(StrEnum):
    """Supported log levels (names accepted by :mod:`logging`)."""

    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"


_ONE_MIB = 1024 * 1024


class Settings(BaseSettings):
    """All tunable settings, with their safe defaults.

    Attributes:
        ollama_url: Base URL of the Ollama HTTP API.
        model: Default rule generation model tag (Sigma-Bench's best, ADR 0025).
        extract_model: Default TTP extraction model tag (M2's best, ADR 0025).
        embed_model: Embedding model tag used for retrieval indexes (from M2 onwards);
            ``forge doctor`` checks it is installed.
        temperature: Sampling temperature; 0 makes evaluation runs deterministic and cacheable.
        seed: Seed passed to the model and to any other randomness.
        llm_timeout_s: Per-request timeout for LLM calls, in seconds.
        llm_max_response_bytes: Hard cap on the size of one LLM HTTP response body.
        cache_dir: Directory for cached LLM responses.
        datasets_manifest: The dataset catalogue (``datasets/manifest.yaml``).
        datasets_dir: Where downloaded dataset files are stored (never committed).
        events_db: SQLite event store the loader writes and the executor reads.
        sigma_rules_dir: A SigmaHQ ``rules/`` checkout, used to resolve ``reference_rule``.
        dataset_timeout_s: Per-request timeout for dataset downloads, in seconds.
        attack_bundle: The pinned ATT&CK Enterprise STIX bundle (``forge attack download``).
        attack_index: The technique vector index (``forge attack index``).
        embed_document_prefix: Prefix the embedding model expects on indexed documents.
        embed_query_prefix: Prefix the embedding model expects on queries.
        ingest_max_bytes: Largest report accepted (URL or file), in bytes.
        ingest_max_pdf_pages: Largest PDF accepted, in pages.
        ingest_timeout_s: Per-request timeout for fetching reports, in seconds.
        chunk_tokens: Target chunk size in estimated tokens (4 characters per token).
        chunk_overlap_tokens: Estimated tokens repeated between consecutive chunks.
        candidates_k: Candidate techniques retrieved per extracted behaviour.
        min_confidence: Technique picks the model rates below this are dropped.
        extract_num_ctx: Context window (tokens) requested for extraction calls; must hold
            the instructions, candidates, one chunk and the answer.
        think: Turn a reasoning model's thinking on or off for extraction calls; unset
            keeps the model's default.
        gold_ttps: Gold set read by ``forge bench extraction``.
        field_dictionaries_dir: Directory of field dictionaries (``*.yaml``), one per
            supported log source.
        sigma_index: The SigmaHQ rule vector index (``forge sigma index``).
        pysigma_cache_dir: Where pySigma caches the parsed ATT&CK data ``sigma check``
            reads from FORGE_ATTACK_BUNDLE.
        examples_k: SigmaHQ rules shown to the model as examples per generated rule
            (0 generates without examples).
        max_repairs: Static repair rounds after the first draft (the README caps it at 3).
        max_dynamic_repairs: Dynamic repair rounds after a rule fails its dev-split test
            (M4; capped at 3 like static repair).
        min_recall: Dev-split recall below which a valid rule is sent back for repair.
        max_false_positives: Benign dev-split matches above which a valid rule is sent
            back for repair.
        runs_db: SQLite file where benchmark runs record every attempt and score.
        generate_num_ctx: Context window (tokens) requested for generation calls; must
            hold the instructions, field list, examples and the answer.
        rule_author: ``author`` written into generated rules.
        generation_tasks: Task file read by ``forge bench generation``.
        experiments: The M6 experiment grid (models and context variants) read by
            ``forge bench ablation`` and ``forge bench report``.
        results_dir: Where benchmark results and charts are written and checked.
        reports_cache_dir: Where fetched gold-set report snapshots are kept.
        kusto_toolchain_dir: The isolated KQL conversion environment (ADR 0020), set up
            with ``uv sync --project toolchains/kusto --locked``.
        log_level: Minimum log level.
        log_format: ``text`` for humans, ``json`` for machine-readable structured logs.
    """

    model_config = SettingsConfigDict(
        env_prefix="FORGE_",
        env_file=".env",
        env_file_encoding="utf-8",
        # A project .env may hold variables for other tools, so unknown keys are ignored.
        extra="ignore",
        frozen=True,
    )

    ollama_url: HttpUrl = HttpUrl("http://127.0.0.1:11434")
    model: Annotated[str, Field(min_length=1, max_length=200)] = "qwen2.5-coder:7b"
    extract_model: Annotated[str, Field(min_length=1, max_length=200)] = "llama3.1:8b"
    embed_model: Annotated[str, Field(min_length=1, max_length=200)] = "nomic-embed-text"
    temperature: Annotated[float, Field(ge=0.0, le=2.0)] = 0.0
    seed: int = 42
    llm_timeout_s: Annotated[float, Field(gt=0.0, le=3600.0)] = 300.0
    llm_max_response_bytes: Annotated[int, Field(gt=0, le=64 * _ONE_MIB)] = 4 * _ONE_MIB
    cache_dir: Path = Path(".forge-cache/llm")
    datasets_manifest: Path = Path("datasets/manifest.yaml")
    datasets_dir: Path = Path("datasets/data")
    events_db: Path = Path(".forge-cache/events.sqlite")
    sigma_rules_dir: Path = Path("vendor/sigma/rules")
    dataset_timeout_s: Annotated[float, Field(gt=0.0, le=3600.0)] = 120.0
    attack_bundle: Path = Path(".forge-cache/attack/enterprise-attack-19.2.json")
    attack_index: Path = Path(".forge-cache/attack/attack-index.npz")
    embed_document_prefix: Annotated[str, Field(max_length=100)] = "search_document: "
    embed_query_prefix: Annotated[str, Field(max_length=100)] = "search_query: "
    ingest_max_bytes: Annotated[int, Field(gt=0, le=256 * _ONE_MIB)] = 20 * _ONE_MIB
    ingest_max_pdf_pages: Annotated[int, Field(gt=0, le=5000)] = 300
    ingest_timeout_s: Annotated[float, Field(gt=0.0, le=600.0)] = 60.0
    chunk_tokens: Annotated[int, Field(ge=200, le=32_000)] = 600
    chunk_overlap_tokens: Annotated[int, Field(ge=0, le=4000)] = 60
    candidates_k: Annotated[int, Field(ge=1, le=50)] = 10
    min_confidence: Annotated[float, Field(ge=0.0, le=1.0)] = 0.85
    extract_num_ctx: Annotated[int, Field(ge=2048, le=131_072)] = 8192
    think: bool | None = None
    gold_ttps: Path = Path("bench/gold/ttps.yaml")
    reports_cache_dir: Path = Path(".forge-cache/reports")
    field_dictionaries_dir: Path = Path("field_dictionaries")
    sigma_index: Path = Path(".forge-cache/sigma/sigma-index.npz")
    pysigma_cache_dir: Path = Path(".forge-cache/pysigma")
    examples_k: Annotated[int, Field(ge=0, le=10)] = 3
    max_repairs: Annotated[int, Field(ge=0, le=3)] = 3
    max_dynamic_repairs: Annotated[int, Field(ge=0, le=3)] = 3
    min_recall: Annotated[float, Field(ge=0.0, le=1.0)] = 0.8
    max_false_positives: Annotated[int, Field(ge=0, le=10_000)] = 0
    runs_db: Path = Path(".forge-cache/runs.sqlite")
    generate_num_ctx: Annotated[int, Field(ge=2048, le=131_072)] = 8192
    rule_author: Annotated[str, Field(min_length=1, max_length=200)] = "Sigma Forge"
    generation_tasks: Path = Path("bench/generation/tasks.yaml")
    experiments: Path = Path("bench/experiments.yaml")
    results_dir: Path = Path("bench/results")
    kusto_toolchain_dir: Path = Path("toolchains/kusto")
    log_level: LogLevel = LogLevel.INFO
    log_format: LogFormat = LogFormat.TEXT


def load_settings() -> Settings:
    """Load settings from the environment and ``.env``.

    Returns:
        The validated settings.

    Raises:
        ConfigError: If any value is missing, malformed or out of range. The message
            lists every offending field so the user can fix them in one pass.
    """
    try:
        return Settings()
    except ValidationError as exc:
        problems = "; ".join(
            f"FORGE_{'_'.join(str(p) for p in err['loc']).upper()}: {err['msg']}"
            for err in exc.errors()
        )
        msg = f"Invalid configuration: {problems}"
        raise ConfigError(msg) from exc
