# Knowledge base — source-scoped RAG corpus

The AI Analyst's **RFC / EXOS** tab retrieves from ONE corpus at a time:

| CONTEXT selection | Corpus used | Drop documents in |
|---|---|---|
| `RFC Standard`        | RFC / IEEE standards only        | `knowledge_base/rfcs/` |
| `EXOS / Switch Engine`| Extreme documentation only       | `knowledge_base/exos/` |

`.txt` and `.md` files in these directories are chunked and indexed at startup
(see `_EmbeddedKB._ingest_text_file`). Scope is decided by `_chunk_scope()` from
each chunk's `source`; files ingested from `rfcs/` and `protocols/` are scoped
`rfc`, files from `exos/` and `runbooks/` are scoped `exos`. The two indexes are
disjoint — an EXOS-mode query can never return an RFC chunk, and vice versa.

Retrieval quality is bounded by what is in here. The built-in KB
(`_BUILTIN_KB`) ships 20 standards chunks and 11 EXOS chunks; add real
documentation here to improve answers.
