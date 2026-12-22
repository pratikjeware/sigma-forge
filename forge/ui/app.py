"""The Sigma Forge web UI (M7, ADR 0025): run a report and inspect what the pipeline did.

Start it with ``forge ui``, which serves this script on ``127.0.0.1`` only. Two pages:

* **New run**: paste a report URL (or a local path), watch the steps of
  :func:`forge.flow.run_report` arrive live, then inspect each TTP's rule: the evidence
  quote, the final rule, every attempt with its findings, dev score and diff against
  the previous attempt, the held-out score, the conversions and the test events.
  Write the files to the output directory, download them as a zip or open a pull
  request, exactly as ``forge run --pr`` does.
* **Past runs**: browse every run recorded in ``FORGE_RUNS_DB`` (``forge run`` and the
  benchmarks), with the same attempt diffs and held-out scores.

The script holds layout only; what it shows comes from :mod:`forge.ui.views` and the
pipeline. Untrusted text reaches Markdown-rendering elements only through
:func:`~forge.ui.views.plain` (``tests/unit/test_ui.py`` checks every call).
"""

from pathlib import Path
from typing import Final

import streamlit as st

from forge.cli_run import make_converter
from forge.config import ConfigError, Settings, load_settings
from forge.convert.targets import ConversionStatus, Target
from forge.errors import ForgeError
from forge.flow import RunEvent, RunResult, pull_request, run_report
from forge.logging_config import configure_logging
from forge.output.emit import EmitResult, emit
from forge.output.pr import PullRequestPublisher
from forge.pipeline import TTPOutcome
from forge.runs import RunStore, StoredAttempt
from forge.ui.views import (
    attempt_views,
    bundle,
    findings_text,
    plain,
    run_label,
    score_rows,
    stored_attempts,
)

PAGE_RUN: Final = "New run"
PAGE_HISTORY: Final = "Past runs"
RESULT_KEY: Final = "forge_result"
WRITTEN_KEY: Final = "forge_written"


def _attempts(attempts: list[StoredAttempt]) -> None:
    for view in attempt_views(attempts):
        st.subheader(plain(view.heading))
        st.text(view.status)
        if view.attempt.findings:
            st.code(findings_text(view.attempt.findings), language=None)
        if view.diff:
            st.code(view.diff, language="diff")
        elif view.attempt.rule_yaml is not None:
            st.code(view.attempt.rule_yaml, language="yaml")


def _conversions(outcome: TTPOutcome) -> None:
    record = outcome.record
    if record is None:
        return
    for c in record.conversions:
        detail = c.pipeline or "no pipeline"
        st.text(f"{c.target.label}: {c.status.value} ({detail}) {c.message or c.mapping}")
        if c.status is ConversionStatus.OK:
            for query in c.queries:
                st.code(query, language="sql")


def _outcome(outcome: TTPOutcome) -> None:
    ttp = outcome.ttp
    record = outcome.record
    title = record.title if record is not None else "no rule"
    with st.expander(f"{plain(ttp.technique_id)} {plain(title)}", expanded=record is not None):
        st.text(f"{ttp.technique_name} ({ttp.tactic}); evidence: {ttp.evidence_quote}")
        if record is None:
            reason = outcome.not_emitted.reason if outcome.not_emitted else "unknown"
            st.text(f"Not emitted: {reason}")
        else:
            st.dataframe(score_rows({"dev": record.dev, "held-out": record.held_out}))
        rule, iterations, conversions, tests = st.tabs(
            ["Rule", "Iterations", "Conversions", "Test events"]
        )
        with rule:
            if record is not None:
                st.code(record.rule_yaml, language="yaml")
        with iterations:
            if outcome.result is not None:
                _attempts(stored_attempts(outcome.result))
        with conversions:
            _conversions(outcome)
        with tests:
            if record is not None:
                if record.tests_note:
                    st.text(record.tests_note)
                st.json({"positive": list(record.positive), "negative": list(record.negative)})


def _publish(out: Path, result: RunResult, written: EmitResult) -> None:
    try:
        publisher = PullRequestPublisher(out)
        publisher.preflight()
        url = publisher.publish(pull_request(written, result.record))
    except ForgeError as exc:
        st.error(plain(str(exc), limit=500))
        return
    st.success("Pull request opened")
    st.code(url, language=None)


def _actions(out: Path, result: RunResult) -> None:
    if not result.record.rules:
        st.warning("No rule passed validation; there is nothing to write.")
        return
    if st.button("Write files to the output directory"):
        try:
            st.session_state[WRITTEN_KEY] = emit(out, result.record)
        except ForgeError as exc:
            st.error(plain(str(exc), limit=500))
    written: EmitResult | None = st.session_state.get(WRITTEN_KEY)
    if written is None:
        return
    st.text(f"Written to {written.out}; summary {written.summary}")
    st.download_button(
        "Download the files (zip)",
        data=bundle(written),
        file_name="sigma-forge-detections.zip",
        mime="application/zip",
    )
    if st.button("Open a pull request"):
        _publish(out, result, written)


def _run(settings: Settings, source: str, model: str, targets: list[Target]) -> None:
    st.session_state.pop(RESULT_KEY, None)
    st.session_state.pop(WRITTEN_KEY, None)
    with st.status("Running the pipeline", expanded=True) as status:

        def show(event: RunEvent) -> None:
            st.text(event.message)

        try:
            converter = make_converter(settings, targets)
            st.session_state[RESULT_KEY] = run_report(settings, source, model, converter, show)
        except ForgeError as exc:
            status.update(label="The run failed", state="error")
            st.error(plain(str(exc), limit=500))
            return
        status.update(label="Run finished", state="complete", expanded=False)


def _run_page(settings: Settings) -> None:
    st.title("Sigma Forge")
    source = st.text_input("Report URL or local path")
    model = st.text_input("Generation model", value=settings.model)
    targets = st.multiselect(
        "Query languages", list(Target), default=list(Target), format_func=lambda t: t.label
    )
    out = Path(st.text_input("Output directory", value="detections"))
    if st.button("Run", disabled=not source.strip() or not model.strip()):
        _run(settings, source.strip(), model.strip(), targets)
    result: RunResult | None = st.session_state.get(RESULT_KEY)
    if result is None:
        return
    record = result.record
    st.header("Rules")
    st.text(
        f"Run #{result.run_id}: {record.ttps} TTP(s), {len(record.rules)} rule(s), "
        f"{len(record.not_emitted)} not emitted; extraction {record.extract_model}, "
        f"generation {record.model}"
    )
    for outcome in result.outcomes:
        _outcome(outcome)
    _actions(out, result)


def _history_page(settings: Settings) -> None:
    st.title("Past runs")
    try:
        store = RunStore.open(settings.runs_db, read_only=True)
    except ForgeError as exc:
        st.info(plain(str(exc), limit=500))
        return
    try:
        runs = store.runs()
        if not runs:
            st.info("No run has been recorded yet.")
            return
        chosen = st.selectbox("Run", runs, format_func=run_label)
        if not chosen.tasks:
            st.info("This run recorded no task.")
            return
        task = st.selectbox("Task", chosen.tasks)
        held = store.held_out(chosen.run_id, task)
        st.dataframe(score_rows(held))
        _attempts(store.attempts(chosen.run_id, task))
    except ForgeError as exc:
        st.error(plain(str(exc), limit=500))
    finally:
        store.close()


def main() -> None:
    """Render the app (Streamlit re-runs the script on every interaction)."""
    st.set_page_config(page_title="Sigma Forge", layout="wide")
    try:
        settings = load_settings()
    except ConfigError as exc:
        st.error(plain(str(exc), limit=500))
        return
    configure_logging(settings.log_level, settings.log_format)
    page = st.sidebar.radio("Page", [PAGE_RUN, PAGE_HISTORY])
    if page == PAGE_RUN:
        _run_page(settings)
    else:
        _history_page(settings)


if __name__ == "__main__":
    main()
