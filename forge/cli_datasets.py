"""``forge datasets ...`` and ``forge execute``: fetch, load and query labelled datasets.

Typical flow::

    forge datasets download          # fetch and checksum every manifest entry
    forge datasets load              # parse them into the SQLite event store
    forge datasets verify            # score each dataset's reference SigmaHQ rule
    forge execute rule.yml --dataset <id>
"""

from pathlib import Path
from typing import Annotated, Final

import httpx
import typer

from forge.cli_support import fail, load_cli_settings
from forge.config import Settings
from forge.datasets.download import download_all
from forge.datasets.manifest import DatasetEntry, Manifest, load_manifest
from forge.errors import ForgeError
from forge.execute.evaluate import RuleEvaluation, evaluate_rule
from forge.execute.loader import EventStore
from forge.execute.sqlite_exec import SigmaExecutor

MAX_RULE_BYTES: Final = 1024 * 1024
DEFAULT_MIN_RECALL: Final = 0.9

datasets_app = typer.Typer(help="Download, load and verify the labelled attack datasets.")

OnlyOption = Annotated[
    list[str] | None,
    typer.Option("--only", help="Restrict to this dataset id (repeatable)."),
]


class RuleFileError(ForgeError):
    """Raised when a rule file cannot be read."""


def _selected(manifest: Manifest, only: list[str] | None) -> list[DatasetEntry]:
    return [manifest.get(i) for i in only] if only else list(manifest.datasets)


def _manifest(settings: Settings) -> Manifest:
    try:
        return load_manifest(settings.datasets_manifest)
    except ForgeError as exc:
        raise fail(exc) from exc


def read_rule(path: Path) -> str:
    """Read a Sigma rule file, bounded to 1 MiB.

    Raises:
        RuleFileError: If the file is missing, unreadable or too large.
    """
    try:
        if path.stat().st_size > MAX_RULE_BYTES:
            msg = f"Rule file {path} is larger than {MAX_RULE_BYTES} bytes"
            raise RuleFileError(msg)
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        msg = f"Cannot read rule file {path}: {exc}"
        raise RuleFileError(msg) from exc


@datasets_app.command("download")
def download(only: OnlyOption = None) -> None:
    """Download the manifest's datasets, verifying each SHA-256.

    Files already present with the right checksum are skipped, so re-running is cheap.

    Examples:
        forge datasets download
        forge datasets download --only t1033_whoami_priv_whoami_priv_sysmon
    """
    settings = load_cli_settings()
    manifest = _manifest(settings)
    try:
        entries = _selected(manifest, only)
        with httpx.Client(timeout=settings.dataset_timeout_s, follow_redirects=True) as http:
            results = download_all(manifest, entries, settings.datasets_dir, http)
    except ForgeError as exc:
        raise fail(exc) from exc
    for result in results:
        typer.echo(f"[ok] {result.dataset_id}: {result.status}")
    typer.echo(f"{len(results)} dataset(s) ready in {settings.datasets_dir}")


@datasets_app.command("load")
def load(only: OnlyOption = None) -> None:
    """Parse downloaded datasets into the SQLite event store, labelling every event.

    Datasets already loaded with the same checksum and labels are skipped.

    Examples:
        forge datasets load
        forge datasets load --only t1033_whoami_priv_whoami_priv_sysmon
    """
    settings = load_cli_settings()
    manifest = _manifest(settings)
    try:
        entries = _selected(manifest, only)
        store = EventStore.open(settings.events_db)
        try:
            for entry in entries:
                result = store.load(entry, settings.datasets_dir / entry.file_name)
                state = "unchanged" if result.skipped else "loaded"
                typer.echo(
                    f"[ok] {entry.id}: {result.events} events, {result.malicious} malicious "
                    f"-> {result.table} ({state})"
                )
        finally:
            store.close()
    except ForgeError as exc:
        raise fail(exc) from exc


def _row(evaluation: RuleEvaluation, min_recall: float) -> tuple[str, bool]:
    recall = evaluation.recall
    ok = recall is not None and recall >= min_recall and evaluation.benign_matches_elsewhere == 0
    shown = "n/a" if recall is None else f"{recall:.2f}"
    line = (
        f"[{'ok' if ok else '--'}] {evaluation.dataset_id}: recall {shown} "
        f"({evaluation.true_positives}/{evaluation.malicious_events}), "
        f"fp in file {evaluation.false_positives}, benign matches elsewhere "
        f"{evaluation.benign_matches_elsewhere}/{evaluation.benign_events_elsewhere}"
    )
    return line, ok


@datasets_app.command("verify")
def verify(
    only: OnlyOption = None,
    min_recall: Annotated[
        float, typer.Option(min=0.0, max=1.0, help="Recall a reference rule must reach.")
    ] = DEFAULT_MIN_RECALL,
) -> None:
    """Score each dataset's reference SigmaHQ rule against the ground-truth labels.

    A dataset passes when its reference rule reaches --min-recall on the dataset's
    malicious events and matches no benign event of any other loaded dataset (the
    "unrelated benign set"). Needs `forge datasets load` and a SigmaHQ checkout at
    FORGE_SIGMA_RULES_DIR (`scripts/toolchain_smoke.sh` creates one).

    Example:
        forge datasets verify --min-recall 0.9
    """
    settings = load_cli_settings()
    manifest = _manifest(settings)
    passed = total = 0
    try:
        store = EventStore.open(settings.events_db)
        try:
            for entry in _selected(manifest, only):
                if entry.reference_rule is None:
                    continue
                rule = read_rule(settings.sigma_rules_dir / entry.reference_rule)
                line, ok = _row(evaluate_rule(store, rule, entry.id), min_recall)
                typer.echo(f"{line}  [{entry.reference_rule}]")
                passed += ok
                total += 1
        finally:
            store.close()
    except ForgeError as exc:
        raise fail(exc) from exc
    typer.echo(
        f"{passed}/{total} reference rules reach recall >= {min_recall} "
        "with zero matches on unrelated benign events"
    )


def execute(
    rule: Annotated[Path, typer.Argument(help="Sigma rule file (YAML).")],
    dataset: Annotated[
        str | None, typer.Option(help="Score against this dataset's labels.")
    ] = None,
) -> None:
    """Run a Sigma rule against the loaded datasets and report what it matches.

    Without --dataset, prints the number of matching events per dataset. With
    --dataset, also prints recall and false-positive counts for that dataset.

    Examples:
        forge execute vendor/sigma/rules/windows/process_creation/<rule>.yml
        forge execute my_rule.yml --dataset t1033_whoami_priv_whoami_priv_sysmon
    """
    settings = load_cli_settings()
    try:
        text = read_rule(rule)
        store = EventStore.open(settings.events_db)
        try:
            if dataset is not None:
                line, _ = _row(evaluate_rule(store, text, dataset), DEFAULT_MIN_RECALL)
                typer.echo(line)
                return
            matches = SigmaExecutor(store).run(text)
            counts = store.count_by_dataset(matches.rule.table, matches.row_ids)
        finally:
            store.close()
    except ForgeError as exc:
        raise fail(exc) from exc
    typer.echo(f"{matches.rule.title}: {len(matches.row_ids)} match(es) in {matches.rule.table}")
    for dataset_id, count in sorted(counts.items()):
        typer.echo(f"  {dataset_id}: {count}")
