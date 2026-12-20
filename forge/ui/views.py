"""What the web UI shows, computed without Streamlit (M7, ADR 0025).

The Streamlit script (:mod:`forge.ui.app`) only lays out what these functions return,
so everything it displays is unit-tested here: each attempt next to a diff against the
previous rendered rule, score tables, run labels and the downloadable bundle.

Text from a report or a model is untrusted (it may hold prompt-injection or Markdown
meant to load a remote image). The app shows it only in elements that render plain
text (code blocks, text, tables, JSON); where Streamlit renders Markdown (labels,
headers, alerts) the text goes through :func:`plain` first. A test checks every such
call site in the app.
"""

import difflib
import io
import re
import zipfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from forge.generate.generator import GenerationResult
from forge.output.emit import EmitResult
from forge.runs import StoredAttempt, StoredRun
from forge.score import Score
from forge.validate.findings import Finding

MAX_LABEL_CHARS: Final = 120
SCORE_FIELDS: Final = ("tp", "fp", "fn", "precision", "recall", "f1", "noise_per_10k")
_MARKDOWN: Final = re.compile(r"([\\`*_{}\[\]()#+\-.!|<>~$:=^&@\"'])")


def plain(text: str, limit: int = MAX_LABEL_CHARS) -> str:
    r"""Make untrusted text safe for a Markdown-rendering element: one line, escaped.

    Every Markdown, HTML-entity, colour (``:red[...]``) and emoji (``:smile:``)
    character is backslash-escaped, line breaks become spaces and the text is cut to
    ``limit`` characters (before escaping) with an ellipsis.

    Example:
        >>> print(plain("![x](https://evil.test/p.png) :red[hi]"))
        \!\[x\]\(https\://evil\.test/p\.png\) \:red\[hi\]
        >>> plain("a\nb", limit=2)
        'a…'
    """
    one_line = " ".join(text.split())
    if len(one_line) > limit:
        one_line = one_line[: limit - 1] + "…"
    return _MARKDOWN.sub(r"\\\1", one_line)


@dataclass(frozen=True, slots=True)
class AttemptView:
    """One attempt as the UI shows it.

    Attributes:
        attempt: The recorded attempt.
        heading: ``#<n> <kind>`` with ``(final)`` on the selected attempt.
        status: Static validation and dev-test outcome, one line.
        diff: Unified diff against the previous attempt that rendered a rule (empty
            for the first rendered rule or an attempt that rendered none).
    """

    attempt: StoredAttempt
    heading: str
    status: str
    diff: str


def stored_attempts(result: GenerationResult) -> list[StoredAttempt]:
    """A live generation result's attempts in the form the run database returns them."""
    selected = result.selected % len(result.attempts) if result.attempts else -1
    return [
        StoredAttempt(
            idx=i,
            kind=str(a.kind),
            selected=i == selected,
            cached=a.cached,
            eval_count=a.eval_count,
            failure=a.failure,
            rule_yaml=a.rule_yaml,
            findings=a.findings,
            dev_score=a.test.score if a.test is not None else None,
            dev_error=a.test.error if a.test is not None else None,
        )
        for i, a in enumerate(result.attempts)
    ]


def rule_diff(previous: str, current: str, before: str, after: str) -> str:
    r"""Unified diff of two rule texts, labelled ``before`` and ``after``.

    Example:
        >>> print(rule_diff("a: 1\n", "a: 2\n", "#1", "#2"), end="")
        --- #1
        +++ #2
        @@ -1 +1 @@
        -a: 1
        +a: 2
    """
    lines = difflib.unified_diff(
        previous.splitlines(keepends=True),
        current.splitlines(keepends=True),
        fromfile=before,
        tofile=after,
    )
    return "".join(lines)


def _status(a: StoredAttempt) -> str:
    if a.failure is not None:
        return f"no usable answer: {a.failure}"
    errors = sum(f.blocking for f in a.findings)
    warnings = len(a.findings) - errors
    valid = "statically valid" if a.rule_yaml is not None and not errors else f"{errors} error(s)"
    parts = [valid, f"{warnings} warning(s)"]
    if a.dev_score is not None:
        parts.append(f"dev {score_line(a.dev_score)}")
    elif a.dev_error is not None:
        parts.append(f"dev test failed: {a.dev_error}")
    return "; ".join(parts)


def attempt_views(attempts: Sequence[StoredAttempt]) -> list[AttemptView]:
    """Each attempt with its status and its diff against the previous rendered rule."""
    views: list[AttemptView] = []
    previous: tuple[str, str] | None = None
    for a in attempts:
        heading = f"#{a.idx + 1} {a.kind}" + (" (final)" if a.selected else "")
        diff = ""
        if a.rule_yaml is not None:
            if previous is not None:
                diff = rule_diff(previous[1], a.rule_yaml, previous[0], f"#{a.idx + 1}")
            previous = (f"#{a.idx + 1}", a.rule_yaml)
        views.append(AttemptView(a, heading, _status(a), diff))
    return views


def _metric(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def score_line(score: Score) -> str:
    """A score in one line.

    Example:
        >>> score_line(Score.from_counts(malicious=4, benign=100, tp=3, fp=1))
        'TP 3, FP 1, FN 1, P 0.750, R 0.750, F1 0.750'
    """
    return (
        f"TP {score.tp}, FP {score.fp}, FN {score.fn}, P {_metric(score.precision)}, "
        f"R {_metric(score.recall)}, F1 {_metric(score.f1)}"
    )


def score_rows(scores: Mapping[str, Score | None]) -> list[dict[str, object]]:
    """One table row per named score (``split`` plus :data:`SCORE_FIELDS`).

    A missing score (the rule was not tested on that split) gives a row of ``n/a``.
    """
    rows: list[dict[str, object]] = []
    for name, score in scores.items():
        row: dict[str, object] = {"split": name}
        for field in SCORE_FIELDS:
            value = getattr(score, field) if score is not None else None
            row[field] = value if isinstance(value, int) else _metric(value)
        rows.append(row)
    return rows


def run_label(run: StoredRun) -> str:
    """How a recorded run is listed: id, start time, command, model, task count.

    Example:
        >>> print(
        ...     run_label(StoredRun(3, "2026-12-20T10:00:00+00:00", "run", {"model": "m"}, ("a",)))
        ... )
        #3  2026-12-20 10:00  run  m  (1 task)
    """
    model = run.config.get("model", "")
    tasks = f"{len(run.tasks)} task" + ("" if len(run.tasks) == 1 else "s")
    return (
        f"#{run.run_id}  {run.started_at[:16].replace('T', ' ')}  {run.command}  {model}  ({tasks})"
    )


def bundle(written: EmitResult) -> bytes:
    """The emitted files as a zip archive, paths relative to the output directory."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in written.files():
            archive.write(path, path.relative_to(written.out).as_posix())
    return buffer.getvalue()


def findings_text(findings: Iterable[Finding]) -> str:
    """One finding per line, as ``severity code: message`` (empty when there are none)."""
    return "\n".join(f"{f.severity} {f.code}: {f.message}" for f in findings)
