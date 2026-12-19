# 0010. Report ingestion with trafilatura and pypdfium2 (not PyMuPDF)

- Status: Accepted
- Date: 2026-12-19

## Context

M2 ingests threat reports from the web: HTML pages and PDF advisories. The README names
`trafilatura` for HTML and `pymupdf` for PDF. Reports are untrusted input: they come from
arbitrary URLs and some are deliberately crafted.

Checked on 2026-12-19:

- **trafilatura 2.4.0** is Apache-2.0. `trafilatura.extract(..., output_format="markdown",
  include_tables=True)` keeps headings and tables, which the evaluation needs to locate
  and remove a report's own ATT&CK tables, and drops navigation, scripts and footers.
- **PyMuPDF** is dual-licensed **AGPL-3.0** or commercial. Sigma Forge is MIT
  ([ADR 0006](0006-mit-licence.md)); depending on an AGPL library would put AGPL terms on
  anyone distributing or serving the combined work.
- **pypdfium2 5.15.2** is Apache-2.0 / BSD-3-Clause and wraps Google's PDFium, the
  engine Chrome uses, which is continuously fuzzed. Its wheels are built without V8 and
  XFA, so parsing a PDF cannot run JavaScript embedded in it.
- **pypdf** (BSD) is pure Python and has had several denial-of-service CVEs on crafted
  files; its text extraction on the CISA PDFs was not better than PDFium's.

## Decision

- HTML: trafilatura, Markdown output with tables, `favor_recall=True` (advisories put
  technical details in tables; losing them costs recall).
- PDF: **pypdfium2** instead of PyMuPDF, page by page, with a page limit
  (`FORGE_INGEST_MAX_PDF_PAGES`, default 300).
- Markdown and text: UTF-8 decode only.
- Every source is size-limited before parsing (`FORGE_INGEST_MAX_BYTES`, default 20 MiB),
  URLs are restricted to http(s), and fetching uses httpx with a timeout and at most five
  redirects. trafilatura's own downloader is never used.
- trafilatura probes urllib3's optional SOCKS support at import time, which makes urllib3
  warn when PySocks is absent. That one warning is ignored for that one import
  (`forge/ingest/convert.py`, issue #13) instead of adding an unused dependency.

## Consequences

- The README's tool table now names pypdfium2.
- PDF text comes out in reading order per page, without Markdown structure. Section
  headings in PDFs are plain lines (for example `MITIGATIONS`), which the evaluation's
  section detection handles.
- Fetching a URL can reach any host the machine can reach, including private addresses.
  That is acceptable for a local CLI run by its user, and is recorded in the threat model;
  a hosted deployment would need an egress allow-list.
