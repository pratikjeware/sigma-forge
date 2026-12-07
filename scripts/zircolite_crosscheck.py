"""Cross-check the Sigma Forge executor against Zircolite on reference SigmaHQ rules.

For every ``(dataset, rule)`` pair in ``datasets/crosscheck.yaml`` this runs the rule
twice over the same downloaded file: once with :class:`forge.execute.sqlite_exec.SigmaExecutor`
(on the event store built by ``forge datasets load``) and once with Zircolite, an
independent Sigma-over-SQLite tool with its own log parsing and flattening. It prints
both match counts and exits non-zero if any pair disagrees.

Zircolite is not a project dependency (it is LGPL-licensed and not on PyPI): the script
expects a checkout with its own environment, created by::

    git clone --depth 1 --branch v4.10.2 https://github.com/wagga40/Zircolite.git vendor/zircolite
    uv sync --project vendor/zircolite

Usage:
    uv run python scripts/zircolite_crosscheck.py [--zircolite-dir vendor/zircolite]
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

import yaml

from forge.config import load_settings
from forge.datasets.manifest import DatasetEntry, DatasetFormat, load_manifest
from forge.execute.loader import EventStore
from forge.execute.sqlite_exec import SigmaExecutor

ZIRCOLITE_TIMEOUT_S = 300
PAIRS_FILE = Path("datasets/crosscheck.yaml")


@dataclass(frozen=True)
class Outcome:
    """Match counts of both engines for one rule on one dataset."""

    dataset_id: str
    rule: str
    forge_matches: int
    zircolite_matches: int

    @property
    def agrees(self) -> bool:
        """Whether both engines matched the same number of events."""
        return self.forge_matches == self.zircolite_matches


def _zircolite_args(entry: DatasetEntry, data_file: Path, rule: Path, out: Path) -> list[str]:
    if entry.format is DatasetFormat.XML_WINEVENTLOG:
        fmt = ["-x", "-f", data_file.suffix.lstrip(".")]
    else:
        fmt = ["-j", "-f", data_file.suffix.lstrip(".")]
    # pySigma's sysmon pipeline maps generic Windows categories to Sysmon event IDs, the same
    # pipeline Sigma Forge's executor applies; other log sources need no pipeline.
    pipeline = ["-p", "sysmon"] if entry.logsource.service == "sysmon" else []
    return [
        "-e", str(data_file), *fmt, "-r", str(rule), *pipeline,
        "-o", str(out), "-l", str(out.with_suffix(".log")), "-q",
    ]  # fmt: skip


def _full_path_config(zircolite_dir: Path, fields: tuple[str, ...], target: Path) -> list[str]:
    """Write a Zircolite config that keeps the rule's nested JSON fields under their full path.

    Zircolite stores a nested JSON value under its leaf name by default (``userIdentity.arn``
    becomes ``arn``), which suits Windows logs but not CloudTrail rules that address nested
    fields. Its ``mappings`` section renames a dotted path to any column name, so mapping each
    nested field the rule reads to itself makes both engines see the same columns.
    """
    nested = {field: field for field in fields if "." in field}
    if not nested:
        return []
    config = yaml.safe_load((zircolite_dir / "config" / "config.yaml").read_text(encoding="utf-8"))
    config["mappings"] = {**config["mappings"], **nested}
    target.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    return ["-c", str(target)]


def run_zircolite(
    zircolite_dir: Path, entry: DatasetEntry, data_file: Path, rule: Path, fields: tuple[str, ...]
) -> int:
    """Run Zircolite on one file with one rule and return its match count."""
    uv = shutil.which("uv")
    if uv is None:
        sys.exit("error: `uv` is not on PATH")
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "detections.json"
        command = [
            uv, "run", "--project", str(zircolite_dir), "python",
            str(zircolite_dir / "zircolite.py"),
            *_zircolite_args(entry, data_file.resolve(), rule.resolve(), out),
            *_full_path_config(zircolite_dir, fields, Path(tmp) / "config.yaml"),
        ]  # fmt: skip
        # Fixed executable (uv from PATH) and argument list, no shell; see issue #9.
        subprocess.run(command, check=True, capture_output=True, timeout=ZIRCOLITE_TIMEOUT_S)  # noqa: S603
        detections = json.loads(out.read_text(encoding="utf-8")) if out.exists() else []
    return sum(int(d["count"]) for d in detections)


def main() -> int:
    """Run every configured pair and report agreement."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--zircolite-dir", type=Path, default=Path("vendor/zircolite"))
    args = parser.parse_args()
    settings = load_settings()
    manifest = load_manifest(settings.datasets_manifest)
    pairs = yaml.safe_load(PAIRS_FILE.read_text(encoding="utf-8"))["datasets"]
    store = EventStore.open(settings.events_db)
    executor = SigmaExecutor(store)
    outcomes = []
    for dataset_id in pairs:
        entry = manifest.get(dataset_id)
        if entry.reference_rule is None:
            sys.exit(f"error: {dataset_id} has no reference_rule")
        rule = settings.sigma_rules_dir / entry.reference_rule
        data_file = settings.datasets_dir / entry.file_name
        forge = executor.run(rule.read_text(encoding="utf-8"), dataset_ids=[dataset_id])
        fields = forge.rule.required_fields
        zircolite = run_zircolite(args.zircolite_dir, entry, data_file, rule, fields)
        outcome = Outcome(dataset_id, entry.reference_rule, len(forge.row_ids), zircolite)
        outcomes.append(outcome)
        mark = "ok" if outcome.agrees else "MISMATCH"
        sys.stdout.write(
            f"[{mark}] {dataset_id}: forge {outcome.forge_matches}, "
            f"zircolite {outcome.zircolite_matches}  [{entry.reference_rule}]\n"
        )
    store.close()
    agreed = sum(o.agrees for o in outcomes)
    sys.stdout.write(f"{agreed}/{len(outcomes)} rules agree\n")
    return 0 if agreed == len(outcomes) else 1


if __name__ == "__main__":
    sys.exit(main())
