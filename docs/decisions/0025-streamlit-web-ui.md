# 0025. A local Streamlit UI over the `forge run` flow, bound to loopback

- Status: Accepted
- Date: 2026-12-20

## Context

M7 asks for a web app: paste a report URL, watch the pipeline steps live, inspect the
rule, the diffs across repair iterations, the scores and the conversions, then download
the result or open a pull request. The README's tech stack names Streamlit. Everything
the app shows already exists: `forge run` (M5) does the work, and the run database
(`FORGE_RUNS_DB`, M4) keeps every attempt of every run and benchmark.

Streamlit 1.68.0 (PyPI, checked 2026-12-20) serves a script over HTTP and WebSocket,
re-runs it on every interaction, has no sign-in, listens on all interfaces unless
`server.address` is set, and renders Markdown in `st.markdown`, `st.write`, headings,
alerts and most widget labels. Its `streamlit.testing.v1.AppTest` runs a script
headless in the test process.

## Decision

1. **One run flow, two front ends.** The body of `forge run` moves to `forge.flow`:
   `run_report()` extracts, generates, scores, converts and records the run, and calls
   an observer after extraction and after each TTP; `pull_request()` builds the PR.
   The CLI's observer prints a line; the app's writes the same line into an
   `st.status` box, which is the live view. Neither front end holds pipeline logic.
2. **Layout only in the script.** `forge/ui/app.py` lays out what `forge.ui.views`
   computes (attempt status lines, unified diffs between consecutive rendered rules,
   score rows, run labels, the zip bundle). The views are unit-tested; the app is
   tested end to end with `AppTest` against the real pipeline with a mocked model, real
   git and a stand-in `gh`, as `forge run --pr` is.
3. **Past runs come from the run database.** `RunStore.open(read_only=True)` uses a
   SQLite `mode=ro` connection and creates nothing; `runs()`, `attempts()` and
   `held_out()` read the records back, so `forge run` and every benchmark run can be
   inspected with the same diff view.
4. **Loopback only.** `forge ui` starts `python -m streamlit run` on `127.0.0.1` with
   XSRF protection and CORS on, usage statistics off, the file watcher off and a minimal
   toolbar. The address is not an option: the app fetches URLs, calls the model, writes
   files and opens pull requests with the user's `gh` credentials, with no sign-in.
5. **Untrusted text is never Markdown.** Rule YAML, queries, evidence quotes, findings
   and step lines go to `st.code`, `st.text`, `st.json` and `st.dataframe`. Wherever a
   Markdown-rendering element must show such text (expander titles, errors), it goes
   through `views.plain()`, which escapes every Markdown, emoji and colour character
   and cuts it to one line. A test parses the script and fails on any Markdown-rendering
   call whose text is not a literal, a module constant or a `plain()` call.
6. **An optional extra.** Streamlit pulls in pandas, pyarrow and a web server, so it is
   the `ui` extra (`sigma-forge[ui]`); the dev group includes it, so `uv sync`, CI,
   mypy and deptry see it, and `forge ui` says how to install it when it is missing.

## Consequences

- A run in the app is the same run as `forge run`: the same files, the same PR, the
  same records in the run database, and its held-out scores carry the same caveat
  (the model may see the reference rule as an example).
- Progress is per step (extraction, then each TTP), not per model call; finer progress
  would need an observer inside the generator, which no milestone asks for.
- The app runs one report at a time in the browser session that started it; it is not
  a multi-user service. Hosting it needs authentication and an egress allow-list
  first (see the threat model).
- Alternatives considered: Gradio (no advantage for this layout and not in the plan),
  a static HTML report per run (no live steps, no PR button), and a FastAPI app with a
  hand-written front end (much more code to secure and test).
