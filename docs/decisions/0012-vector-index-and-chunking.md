# 0012. Exact numpy vector index instead of Chroma; estimated-token chunking

- Status: Accepted
- Date: 2026-12-19

## Context

The README plans Chroma for retrieval over ATT&CK techniques (M2) and SigmaHQ rules
(M3), and chunks of "~1500 tokens with overlap".

- The corpora are small: 697 active techniques in ATT&CK 19.2 and about 3,500 SigmaHQ
  rules. Exact brute-force cosine similarity over 4,000 x 768 float32 vectors is one
  matrix-vector product, well under a millisecond with numpy.
- Chroma brings a server-capable database, onnxruntime, an HTTP stack and anonymous
  telemetry that must be switched off, for no gain at this size. More dependencies also
  mean more `pip-audit` surface in a security project.
- The pipeline talks to several local models with different tokenisers (Qwen, Llama,
  nomic-bert), so no single tokenizer gives "the" token count.
- Ollama's default context window is 4,096 tokens (Ollama 0.40.21) and it truncates
  longer prompts from the start, silently dropping the system prompt. A 1,500-token chunk
  plus instructions, candidates and a long JSON answer does not fit.

## Decision

- `forge/rag/vector_index.py`: L2-normalised float32 matrix, IDs and a metadata record
  (corpus and version, embedding model, hash of the indexed documents) in one `.npz` file,
  loaded with `allow_pickle=False`. Loading refuses an index whose metadata does not match
  the current corpus, model and documents.
- Embeddings come from Ollama's `/api/embed` (`nomic-embed-text` by default) with the
  `search_document: ` / `search_query: ` prefixes that model expects (configurable).
  Embedding calls are cached like temperature-0 chat calls.
- Chunk size is **estimated** as `ceil(characters / 4)`; chunks pack whole paragraphs
  (Markdown tables and headings stay together), split over-long paragraphs at sentence
  ends, and repeat up to 150 estimated tokens of trailing paragraphs in the next chunk.
- Extraction calls set `num_ctx` explicitly (`FORGE_EXTRACT_NUM_CTX`, default 8,192).

## Consequences

- Retrieval has no service to run and is exact, so results are deterministic.
- If a corpus grows past roughly 100,000 items, an approximate index would be worth it;
  the `VectorIndex` interface (`build`, `search`, `save`, `load`) is what would change.
- nomic-embed-text has a 2,048-token context; a 1,500-estimated-token chunk can exceed
  it in real tokens and is then truncated for the *retrieval query only* (the chat model
  still sees the whole chunk). Recorded as a known limitation.
