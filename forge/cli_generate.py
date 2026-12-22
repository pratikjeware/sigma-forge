"""Rule generation commands (M3): index, fields, validate, generate and bench.

``forge sigma index``, ``forge fields list|suggest``, ``forge validate``,
``forge generate`` and ``forge bench generation``.

Typical flow::

    forge sigma index                        # embed the pinned SigmaHQ rules (Ollama)
    forge extract report.html --json > ttps.json
    forge generate ttps.json --out generated/
    forge validate generated/*.yml
    forge bench generation --model qwen2.5:7b-instruct
"""

import datetime
import json
import re
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Final

import httpx
import typer
from pydantic import TypeAdapter, ValidationError

from forge.attack.catalog import AttackCatalog
from forge.bench.generation import (
    GenerationBenchConfig,
    GenerationBenchResult,
    GenerationTask,
    TaskOutcome,
    bench_result,
    load_tasks,
    run_tasks,
    task_stamp,
    task_ttp,
)
from forge.cli_datasets import read_rule
from forge.cli_support import EXIT_CHECK_FAILED, fail, load_cli_settings
from forge.config import Settings
from forge.datasets.manifest import load_manifest
from forge.errors import ForgeError
from forge.execute.loader import EventStore
from forge.fields.dictionary import FieldDictionaries, load_dictionaries
from forge.fields.reference import render_reference
from forge.fields.resolve import resolve_dictionary
from forge.fields.suggest import missing, observed_columns, sigmahq_field_usage
from forge.generate.draft import RuleMetadata
from forge.generate.dynamic import DynamicCriteria
from forge.generate.generator import GenerationResult, GeneratorConfig, RuleGenerator
from forge.llm.cache import FileResponseCache
from forge.llm.client import GenerationOptions, OllamaClient
from forge.models import TTP
from forge.rag.attack_index import EmbeddingConfig
from forge.rag.sigma_index import (
    REBUILD,
    SigmaCorpus,
    SigmaRetriever,
    build_sigma_index,
    sigma_index_meta,
)
from forge.rag.vector_index import VectorIndex
from forge.validate.attack_tags import ExpectedAttack
from forge.validate.chain import RuleValidator, ValidationReport
from forge.validate.schema import SigmaChecker

MAX_BUNDLE_BYTES: Final = 256 * 1024 * 1024
MAX_TTPS_BYTES: Final = 4 * 1024 * 1024
DEFAULT_RESULTS_DIR: Final = Path("bench/results")
_EXTRACT_ONLY_KEYS: Final = ("chunks", "replaced_ids")

sigma_app = typer.Typer(help="Index the pinned SigmaHQ rules for retrieval.")
fields_app = typer.Typer(help="Inspect and curate the field dictionaries.")

ModelOption = Annotated[
    str | None, typer.Option("--model", help="Chat model tag; defaults to FORGE_MODEL.")
]


def _embedding(settings: Settings) -> EmbeddingConfig:
    return EmbeddingConfig(
        model=settings.embed_model,
        document_prefix=settings.embed_document_prefix,
        query_prefix=settings.embed_query_prefix,
    )


def _llm_http(settings: Settings) -> httpx.Client:
    return httpx.Client(base_url=str(settings.ollama_url), timeout=settings.llm_timeout_s)


def _catalog(settings: Settings) -> AttackCatalog:
    return AttackCatalog.from_bundle(settings.attack_bundle, max_bytes=MAX_BUNDLE_BYTES)


def _validator(settings: Settings, catalog: AttackCatalog) -> RuleValidator:
    checker = SigmaChecker(settings.attack_bundle, settings.pysigma_cache_dir)
    return RuleValidator(checker, load_dictionaries(settings.field_dictionaries_dir), catalog)


@dataclass(frozen=True)
class GenerationContext:
    """Everything rule generation needs, opened once per command."""

    catalog: AttackCatalog
    corpus: SigmaCorpus
    index: VectorIndex
    validator: RuleValidator
    client: OllamaClient

    @property
    def dictionaries(self) -> FieldDictionaries:
        """The field dictionaries the validator checks against."""
        return self.validator.dictionaries

    def generator(
        self,
        settings: Settings,
        model: str,
        stamp: Callable[[], RuleMetadata] | None = None,
        config: GeneratorConfig | None = None,
    ) -> RuleGenerator:
        """A generator with the retriever and validator of this context.

        Args:
            settings: Supplies the embedding settings, and the generator settings for
                ``model`` unless ``config`` is given.
            model: Chat model tag.
            stamp: Source of each rule's ``id``, ``date`` and ``author``.
            config: Generator settings to use instead of those from ``settings`` (the
                M6 ablation varies examples and the field list per run).
        """
        retriever = SigmaRetriever(self.corpus, self.index, self.client, _embedding(settings))
        chosen = config or generator_config(settings, model)
        return RuleGenerator(self.client, self.validator, retriever, chosen, stamp)


def generator_config(settings: Settings, model: str) -> GeneratorConfig:
    """Generator settings for ``model`` from FORGE_* settings."""
    return GeneratorConfig(
        model=model,
        options=GenerationOptions(
            temperature=settings.temperature,
            seed=settings.seed,
            num_ctx=settings.generate_num_ctx,
            think=settings.think,
        ),
        examples_k=settings.examples_k,
        max_repairs=settings.max_repairs,
        max_dynamic_repairs=settings.max_dynamic_repairs,
        criteria=DynamicCriteria(settings.min_recall, settings.max_false_positives),
        author=settings.rule_author,
    )


@contextmanager
def generation_context(
    settings: Settings, *, cache_only: bool = False
) -> Iterator[GenerationContext]:
    """Open the ATT&CK catalogue, SigmaHQ corpus and index, validator and LLM client."""
    catalog = _catalog(settings)
    corpus = SigmaCorpus.from_directory(settings.sigma_rules_dir)
    meta = sigma_index_meta(corpus, _embedding(settings))
    index = VectorIndex.load(settings.sigma_index, meta, rebuild=REBUILD)
    validator = _validator(settings, catalog)
    with _llm_http(settings) as http:
        client = OllamaClient(
            http,
            cache=FileResponseCache(settings.cache_dir),
            max_response_bytes=settings.llm_max_response_bytes,
            cache_only=cache_only,
        )
        yield GenerationContext(catalog, corpus, index, validator, client)


@sigma_app.command("index")
def sigma_index() -> None:
    """Embed every SigmaHQ detection rule with FORGE_EMBED_MODEL and save the index.

    Reads the pinned SigmaHQ checkout (FORGE_SIGMA_RULES_DIR, created by
    scripts/toolchain_smoke.sh) and needs a running Ollama server. About 3,200 rules;
    a few minutes with nomic-embed-text on an Apple M-series laptop.

    Example: forge sigma index
    """
    settings = load_cli_settings()
    try:
        corpus = SigmaCorpus.from_directory(settings.sigma_rules_dir)
        with _llm_http(settings) as http:
            client = OllamaClient(
                http,
                cache=FileResponseCache(settings.cache_dir),
                max_response_bytes=settings.llm_max_response_bytes,
            )
            index = build_sigma_index(corpus, client, _embedding(settings))
        index.save(settings.sigma_index)
    except ForgeError as exc:
        raise fail(exc) from exc
    typer.echo(f"[ok] indexed {len(index.ids)} SigmaHQ rules into {settings.sigma_index}")


@fields_app.command("list")
def fields_list() -> None:
    """List the field dictionaries: log source, number of fields and sources.

    Example: forge fields list
    """
    settings = load_cli_settings()
    try:
        dictionaries = load_dictionaries(settings.field_dictionaries_dir)
    except ForgeError as exc:
        raise fail(exc) from exc
    for d in dictionaries.dictionaries:
        typer.echo(
            f"{d.name:<26} {d.logsource.label:<26} {len(d.fields):>4} fields, "
            f"{len(d.sources)} sources"
        )


@fields_app.command("reference")
def fields_reference() -> None:
    """Print the field dictionary reference page (Markdown) to stdout.

    Example: forge fields reference > docs/reference/field-dictionaries.md
    """
    settings = load_cli_settings()
    try:
        dictionaries = load_dictionaries(settings.field_dictionaries_dir)
    except ForgeError as exc:
        raise fail(exc) from exc
    typer.echo(render_reference(dictionaries), nl=False)


@fields_app.command("suggest")
def fields_suggest(
    name: Annotated[str, typer.Argument(help="Dictionary name, e.g. aws_cloudtrail.")],
    table: Annotated[
        str | None,
        typer.Option(help="Also list event store columns of this table (e.g. aws_cloudtrail)."),
    ] = None,
) -> None:
    """List fields used by SigmaHQ rules (and seen in the event store) but not in a dictionary.

    Use it when curating a dictionary: review each name, then add it to
    field_dictionaries/<name>.yaml with the source it comes from.

    Examples:
        forge fields suggest windows_security
        forge fields suggest aws_cloudtrail --table aws_cloudtrail
    """
    settings = load_cli_settings()
    try:
        dictionary = load_dictionaries(settings.field_dictionaries_dir).by_name(name)
        if dictionary is None:
            typer.echo(f"error: no field dictionary named {name!r}", err=True)
            raise typer.Exit(EXIT_CHECK_FAILED)
        usage = sigmahq_field_usage(settings.sigma_rules_dir, dictionary)
        columns: list[str] = []
        if table is not None:
            store = EventStore.open(settings.events_db)
            try:
                columns = observed_columns(store, table)
            finally:
                store.close()
    except ForgeError as exc:
        raise fail(exc) from exc
    for field in missing(dictionary, usage):
        typer.echo(f"sigmahq  {field}  ({usage[field]} rules)")
    for field in missing(dictionary, columns):
        typer.echo(f"observed {field}")


def validate(
    rules: Annotated[list[Path], typer.Argument(help="Sigma rule files to validate.")],
    technique: Annotated[
        str | None, typer.Option(help="Require this technique tag (e.g. T1059.001).")
    ] = None,
    tactic: Annotated[
        str | None, typer.Option(help="Require this tactic tag (short name, e.g. execution).")
    ] = None,
) -> None:
    """Run the static validators on Sigma rule files.

    The chain is sigma check (pySigma parsing and validators, offline, with the pinned
    ATT&CK release), the field dictionary of the rule's log source, the ATT&CK tag
    checks and the IOC-only lint. Exits 1 if any rule has an error; warnings are
    printed but do not fail.

    Examples:
        forge validate generated/*.yml
        forge validate rule.yml --technique T1033 --tactic discovery
    """
    settings = load_cli_settings()
    if (technique is None) != (tactic is None):
        typer.echo("error: give --technique and --tactic together", err=True)
        raise typer.Exit(2)
    expected = ExpectedAttack(technique, tactic) if technique and tactic else None
    try:
        validator = _validator(settings, _catalog(settings))
        reports = [(path, validator.validate(read_rule(path), expected)) for path in rules]
    except ForgeError as exc:
        raise fail(exc) from exc
    for path, report in reports:
        _print_report(str(path), report)
    if not all(report.passed for _, report in reports):
        raise typer.Exit(EXIT_CHECK_FAILED)


def _print_report(name: str, report: ValidationReport) -> None:
    typer.echo(f"{'[ok]' if report.passed else '[--]'} {name}")
    for finding in report.findings:
        typer.echo(f"     {finding.severity}: {finding.code}: {finding.message}")


def generate(
    ttps_file: Annotated[
        Path, typer.Argument(help="TTPs as JSON, as written by `forge extract --json`.")
    ],
    out: Annotated[Path, typer.Option(help="Directory the passing rules are written to.")] = Path(
        "generated"
    ),
    model: ModelOption = None,
) -> None:
    """Generate, validate and repair one Sigma rule per TTP.

    Each TTP's suggested log source must map to a field dictionary (`forge fields list`):
    exactly, with the platform as product, through an alias such as process ->
    process_creation, or as the product's only dictionary; other TTPs are skipped. Only
    rules that pass every static validator are written, as <out>/<technique>_<title>.yml.
    Exits 1 if any rule failed validation.

    Examples:
        forge generate ttps.json
        forge generate ttps.json --out rules/ --model llama3.1:8b
    """
    settings = load_cli_settings()
    try:
        ttps = _read_ttps(ttps_file)
        with generation_context(settings) as context:
            generator = context.generator(settings, model or settings.model)
            results = []
            for ttp in ttps:
                resolved = resolve_dictionary(ttp, context.dictionaries)
                if resolved is None:
                    typer.echo(
                        f"[skip] {ttp.technique_id}: no field dictionary for log source "
                        f"{ttp.suggested_logsource.model_dump(exclude_none=True)}"
                    )
                    continue
                result = generator.generate(ttp, resolved.dictionary)
                _printgeneration_context(result)
                results.append(result)
    except ForgeError as exc:
        raise fail(exc) from exc
    written = [_write_rule(out, r) for r in results if r.rule_yaml is not None]
    typer.echo(f"{len(written)} of {len(results)} rules passed validation; written to {out}")
    if len(written) != len(results):
        raise typer.Exit(EXIT_CHECK_FAILED)


def _read_ttps(path: Path) -> list[TTP]:
    try:
        if path.stat().st_size > MAX_TTPS_BYTES:
            msg = f"TTP file {path} is larger than {MAX_TTPS_BYTES} bytes"
            raise TTPFileError(msg)
        raw = json.loads(path.read_text(encoding="utf-8"))
        items = raw if isinstance(raw, list) else [raw]
        cleaned = [
            {k: v for k, v in item.items() if k not in _EXTRACT_ONLY_KEYS}
            if isinstance(item, dict)
            else item
            for item in items
        ]
        return TypeAdapter(list[TTP]).validate_python(cleaned)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
        msg = f"Cannot read TTPs from {path}: {exc}"
        raise TTPFileError(msg) from exc


class TTPFileError(ForgeError):
    """The TTP file is missing, too large or not a list of TTPs."""


def _printgeneration_context(result: GenerationResult) -> None:
    status = "[ok]" if result.passed else "[--]"
    typer.echo(
        f"{status} {result.ttp.technique_id:<10} {result.logsource:<26} "
        f"repairs={result.repairs} first draft {'passed' if result.passed_first else 'failed'}"
    )
    last = result.attempts[-1]
    if last.failure:
        typer.echo(f"     error: {last.failure}")
    for finding in last.findings:
        typer.echo(f"     {finding.severity}: {finding.code}: {finding.message}")


def _write_rule(out: Path, result: GenerationResult) -> Path:
    draft = result.attempts[-1].draft
    title = draft.title if draft is not None else "rule"
    slug = re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_")[:80] or "rule"
    path = out / f"{result.ttp.technique_id.lower().replace('.', '_')}_{slug}.yml"
    out.mkdir(parents=True, exist_ok=True)
    path.write_text(result.rule_yaml or "", encoding="utf-8")
    return path


def bench_generation(
    model: ModelOption = None,
    only: Annotated[
        list[str] | None, typer.Option("--only", help="Run only this task id (repeatable).")
    ] = None,
    out: Annotated[
        Path | None,
        typer.Option(help="Result file; defaults to bench/results/m3-generation-<model>.json."),
    ] = None,
    rules_out: Annotated[
        Path | None, typer.Option(help="Also write each passing rule to this directory.")
    ] = None,
    cached: Annotated[
        bool,
        typer.Option(
            "--cached",
            help="Answer only from the LLM cache and check the result equals the --out "
            "file instead of writing it.",
        ),
    ] = False,
) -> None:
    """Generate a rule per task and report the static pass rate (M3 acceptance: 0.85).

    Tasks come from FORGE_GENERATION_TASKS, one per labelled dataset. Each dataset's
    reference SigmaHQ rule is kept out of the examples. Model answers are cached, so
    a re-run with the same settings reproduces the result; with --cached a cache miss
    is an error and the result is compared with the committed file (exit 1 if they
    differ).

    Examples:
        forge bench generation --model qwen2.5:7b-instruct
        forge bench generation --only t1033_whoami_priv_whoami_priv_sysmon
        forge bench generation --model qwen2.5:7b-instruct --cached
    """
    settings = load_cli_settings()
    tag = model or settings.model
    try:
        tasks = load_tasks(settings.generation_tasks).select(only or ())
        manifest = load_manifest(settings.datasets_manifest)
        with generation_context(settings, cache_only=cached) as context:
            config = _bench_config(settings, tag, context)
            today = datetime.date.today()

            def run(task: GenerationTask) -> GenerationResult:
                dictionary = context.dictionaries.for_logsource(task.logsource.as_sigma())
                if dictionary is None:
                    msg = f"Task {task.id}: no field dictionary for {task.logsource.label}"
                    raise TaskSetupError(msg)
                reference = manifest.get(task.id).reference_rule
                exclude = [context.corpus.id_of_path(reference)] if reference else []
                stamp = task_stamp(task.id, settings.rule_author, today)
                generator = context.generator(settings, tag, stamp)
                ttp = task_ttp(task, context.catalog)
                return generator.generate(ttp, dictionary, [i for i in exclude if i])

            outcomes = []
            for task_outcome, result in run_tasks(tasks, run):
                _print_outcome(task_outcome)
                outcomes.append(task_outcome)
                if rules_out is not None and result.rule_yaml is not None:
                    rules_out.mkdir(parents=True, exist_ok=True)
                    (rules_out / f"{task_outcome.id}.yml").write_text(result.rule_yaml)
            result_record = bench_result(outcomes, config)
    except ForgeError as exc:
        raise fail(exc) from exc
    target = out or DEFAULT_RESULTS_DIR / f"m3-generation-{model_slug(tag)}.json"
    _print_bench_summary(result_record)
    if cached:
        _check_reproduced(result_record, target)
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(result_record.model_dump_json(indent=2) + "\n", encoding="utf-8")
    typer.echo(f"results written to {target}")


class TaskSetupError(ForgeError):
    """A generation task cannot be run (no field dictionary for its log source)."""


def _bench_config(
    settings: Settings, model: str, context: GenerationContext
) -> GenerationBenchConfig:
    return GenerationBenchConfig(
        model=model,
        embed_model=settings.embed_model,
        attack_version=context.catalog.version,
        sigma_corpus_sha256=context.index.meta.documents_sha256,
        examples_k=settings.examples_k,
        max_repairs=settings.max_repairs,
        temperature=settings.temperature,
        seed=settings.seed,
        num_ctx=settings.generate_num_ctx,
        think=settings.think,
    )


def model_slug(tag: str) -> str:
    """File-name-safe model tag, e.g. ``qwen2.5-7b-instruct``."""
    return re.sub(r"[^a-z0-9.]+", "-", tag.lower()).strip("-")


def _print_outcome(o: TaskOutcome) -> None:
    errors = ", ".join(o.final_errors) or "-"
    typer.echo(
        f"{'[ok]' if o.passed else '[--]'} {o.id[:52]:<52} {o.logsource:<26} "
        f"first={'pass' if o.passed_first else 'fail'} repairs={o.repairs} errors={errors}"
    )


def _print_bench_summary(result: GenerationBenchResult) -> None:
    s = result.summary
    typer.echo(
        f"static pass rate {s.static_pass_rate:.3f} ({s.passed}/{s.tasks}); single-shot "
        f"{s.static_pass_rate_first:.3f}; field hallucination {s.field_hallucination_rate:.3f}; "
        f"mean repairs {s.mean_repairs:.2f}; unusable answers {s.failed_calls}"
    )
    verdict = "meets" if result.meets_acceptance else "is below"
    typer.echo(f"M3 acceptance (static pass rate >= 0.85): {verdict} the bar")


def _check_reproduced(result: GenerationBenchResult, target: Path) -> None:
    """Exit 1 unless ``result`` equals the committed result file ``target``."""
    try:
        committed = GenerationBenchResult.model_validate_json(target.read_bytes())
    except (OSError, ValidationError) as exc:
        typer.echo(f"Cannot read the committed result {target}: {exc}", err=True)
        raise typer.Exit(EXIT_CHECK_FAILED) from exc
    if committed != result:
        typer.echo(f"[--] the cached run does not reproduce {target}", err=True)
        raise typer.Exit(EXIT_CHECK_FAILED)
    typer.echo(f"[ok] reproduced {target}")
