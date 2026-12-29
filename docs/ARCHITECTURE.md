# Architecture

```
browser ── nginx ─┬─ web        Next.js
                  └─ api        FastAPI ──┐
                     worker     jobs ─────┼── PostgreSQL (data, search, vectors, graph, queue)
                     scheduler  timing ───┘── Redis (rate limits, heartbeats)
```

| Requirement | Where |
|---|---|
| Authentication, RBAC | `app/security.py`, `app/api/auth.py` |
| Ingestion, normalization, enrichment | `app/ingest` in the worker |
| Correlation | `app/intel` in the worker |
| AI orchestration, token tracking | `app/ai` |
| Reports | `app/reports` in the worker |
| Notifications | `app/notify.py` |
| Scheduling | `app/worker/main.py` |

## Decisions

**PostgreSQL instead of OpenSearch and Neo4j.** The volume is tens of thousands to a few million records. PostgreSQL
indexes cover full-text, substring and vector search, and a relationship table with indexes on both ends answers the
graph queries. OpenSearch and Neo4j would add several gigabytes of memory, two more systems to back up, and the risk
that copies disagree. They become worthwhile with tens of millions of records.

**No LangGraph or LlamaIndex.** The assistant has one fixed flow: retrieve, let the model call read-only tools, answer,
validate. It is short enough to read and test directly.

**The queue is a PostgreSQL table.** Jobs are created in the same transaction as the data they refer to. Workers claim
them with `SKIP LOCKED`, and jobs of a stopped worker return to the queue.

## From source to finding

Every record keeps a `source_records` row with the original identifier, URL, payload and content hash. Unchanged
records cost no write, so a repeated synchronization creates no duplicates. Several sources can support one entity.

## Correlation

A relationship is stored only with a named basis, a confidence and at least one evidence record. The bases are listed in
`app/intel/relations.py`: a shared CVE identifier, a relationship published by MITRE ATT&CK, the same MISP event, an
attribution made by the source, an identical name or alias in two catalogs, and others. Similar wording never creates a
relationship. Medium confidence becomes high when two independent sources support the same relationship, except for
leak-site claims.

The activity score of an actor is a CIT RADAR score. Its components are stored and shown on the actor's page.

## AI safeguards

- The backend chooses and runs queries through a fixed set of read-only tools. The model has no access to the database,
  the network or the operating system.
- Collected text is marked as untrusted data and cannot close its own block. It can never start an action. A report is
  created only when the user's own words ask for one.
- After the answer, citations and identifiers are compared with the evidence. Unknown citations and links are removed,
  unknown identifiers are flagged and lower the confidence. An answer without any citation is discarded.
- Without a usable model, the evidence is shown without analysis.
- A report about a subject contains a dossier (`app/reports/dossier.py`): attribution, targets, techniques, malware, attack
  chain, indicators and mitigations, written by fixed rules from stored records. `app/reports/lang.py` holds the
  Indonesian wording. Names, titles and quoted source texts keep their language, unless a configured model translates them.
- Usage is what the provider reported. When it reports none, the number is stored and shown as estimated.

## Comparisons

A percentage is shown only when the earlier period was collected completely. Otherwise the platform would report growth
that is only the effect of its own installation date.

## Explanations on detail pages

`app/intel/explain.py` builds the texts "What this is", "Recommended actions", the explanatory sections and the references
of every record. It uses stored facts and fixed rules, not a language model, and each action names the fact behind it.
"Related records" of news and incidents are found by names shared in headlines. They are a reading aid: they are not
stored as relationships and do not count as evidence.

Explanations of weaknesses come from `app/data/cwe.json`, made from MITRE's CWE list by `scripts/build_cwe.py`.
Copyright The MITRE Corporation. CWE is a trademark of The MITRE Corporation. It is used under the
[CWE Terms of Use](https://cwe.mitre.org/about/termsofuse.html).
