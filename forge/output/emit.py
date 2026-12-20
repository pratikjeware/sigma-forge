"""Write a run's rules, test events and reports to an output directory (README M5).

Layout, relative to the output directory (usually a detection repository)::

    rules/<tactic>/<title_slug>.yml      the validated Sigma rule
    tests/<id>/positive.json             events the rule must match
    tests/<id>/negative.json             events it must not match
    reports/<id>.md                      evidence, scores, validation, conversions
    reports/run-<time>-<source>.md       the run summary with the score table

``<id>`` is the rule's UUID, so test and report paths never collide. Rule file names
come from the title and can: an existing file is never overwritten, a clashing name
gets the first eight characters of the id appended instead. Path parts are reduced to
``[a-z0-9_-]`` so text from a report or model can never leave the output directory.
"""

import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final

from forge.errors import ForgeError
from forge.output.record import RulePaths, RuleRecord, RunRecord
from forge.output.report import rule_report, run_summary

MAX_SLUG: Final = 80
_UUID: Final = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class EmitError(ForgeError):
    """The output directory cannot be written, or a rule id is not a UUID."""


def slug(text: str, sep: str = "_", fallback: str = "rule") -> str:
    """Lower-case ``text`` and reduce it to letters, digits and ``sep``.

    Example:
        >>> slug("Whoami /priv: Privilege Listing!")
        'whoami_priv_privilege_listing'
        >>> slug("../../etc", "-")
        'etc'
    """
    reduced = re.sub(r"[^a-z0-9]+", sep, text.lower()).strip(sep)[:MAX_SLUG].strip(sep)
    return reduced or fallback


@dataclass(frozen=True, slots=True)
class EmitResult:
    """What was written.

    Attributes:
        out: The output directory.
        paths: Each rule's paths, by rule id.
        summary: The run summary path (relative to ``out``).
        summary_text: The run summary, which is also the pull request body.
    """

    out: Path
    paths: dict[str, RulePaths]
    summary: PurePosixPath
    summary_text: str

    def files(self) -> list[Path]:
        """Every written file, as paths under ``out``."""
        relative = [p for paths in self.paths.values() for p in paths.all()]
        return [self.out / p for p in [*relative, self.summary]]


def plan_paths(out: Path, record: RuleRecord, taken: set[PurePosixPath]) -> RulePaths:
    """Choose a rule's paths without clashing with ``taken`` or existing files.

    Raises:
        EmitError: If the rule id is not a lower-case UUID.
    """
    if not _UUID.match(record.rule_id):
        msg = f"Rule id {record.rule_id!r} is not a UUID"
        raise EmitError(msg)
    folder = PurePosixPath("rules") / slug(record.ttp.tactic, "-", "unknown-tactic")
    rule = folder / f"{slug(record.title)}.yml"
    if rule in taken or (out / rule).exists():
        rule = folder / f"{slug(record.title)}_{record.rule_id[:8]}.yml"
    tests = PurePosixPath("tests") / record.rule_id
    return RulePaths(
        rule=rule,
        positive=tests / "positive.json",
        negative=tests / "negative.json",
        report=PurePosixPath("reports") / f"{record.rule_id}.md",
    )


def _test_file(record: RuleRecord, expect: str, events: tuple[dict[str, object], ...]) -> str:
    payload = {
        "rule_id": record.rule_id,
        "dataset": record.dataset_id,
        "expect": expect,
        "note": record.tests_note,
        "events": list(events),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def emit(out: Path, run: RunRecord) -> EmitResult:
    """Write every rule of ``run`` and the run summary under ``out``.

    Raises:
        EmitError: If a file cannot be written or a rule id is not a UUID.
    """
    taken: set[PurePosixPath] = set()
    paths: dict[str, RulePaths] = {}
    for record in run.rules:
        paths[record.rule_id] = plan_paths(out, record, taken)
        taken.add(paths[record.rule_id].rule)
    summary_name = f"run-{run.started:%Y%m%dT%H%M%SZ}-{slug(run.source, '-', 'report')[:40]}.md"
    summary = PurePosixPath("reports") / summary_name
    summary_text = run_summary(run, paths)
    contents: dict[PurePosixPath, str] = {summary: summary_text}
    for record in run.rules:
        p = paths[record.rule_id]
        contents[p.rule] = record.rule_yaml
        contents[p.positive] = _test_file(record, "match", record.positive)
        contents[p.negative] = _test_file(record, "no_match", record.negative)
        contents[p.report] = rule_report(record, p, run)
    try:
        for relative, text in contents.items():
            target = out / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
    except OSError as exc:
        msg = f"Cannot write the output to {out}: {exc}"
        raise EmitError(msg) from exc
    return EmitResult(out, paths, summary, summary_text)
