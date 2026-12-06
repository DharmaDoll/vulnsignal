## What this project is

Lean vulnerability intelligence platform. Ingests external feeds (KEV, EPSS, GHSA, Trivy JSON/DB, go-exploitdb, VEX, Vulnrichment, optional NVD), normalizes them into signals, and produces risk-scored remediation priorities.

**Not a scanner. Not a CMDB. A signal aggregation + decision engine.**

Full architecture: `docs/ARCHITECTURE.md`
Current task plan: `docs/ROADMAP.md`

---

## Answering intelligence questions

Use `python -m scripts.intel search` in the project environment to query the local mart. Use `--theme`, `--term`, `--id`, `--kind`, and explicit time bounds as appropriate. Retrieve supporting source observations with `python -m scripts.intel evidence SIGNAL_ID`. Check time_basis, match.basis, unindexed and feed_status before interpreting results. Run `python -m scripts.intel refresh` to catch up on stored signals. Return findings in the conversation. Export reports when requested.

## Absolute rules

- **Prefer local sources first.** For any repository analysis, use local code, docs, and `db/core.db` before external web sources.
- **Use external sources only when needed.** Fall back to web lookups only when local sources cannot answer the question or the user explicitly asks for current external information.
- **Never query external DBs directly.** All access to Trivy DB and go-exploitdb must go through their adapter modules (`sync/trivy_adapter.py`, `sync/exploit_adapter.py`).
- **Never delete signal history.** Signals table is append-only. Use `observed_at` for ordering.
- **Never overwrite higher-trust data with lower-trust data.** See trust hierarchy in `docs/FEEDS.md`.
- **Always run `db/migrate.py` before any DB operation in tests or scripts.**
- **Never let raw external DB column names leak outside adapter files.**
- **On fetch failure, fall back to cached data. Never leave DB empty.**

---

## Repository layout

```
project/
├── AGENTS.md                  ← you are here
├── docs/
│   ├── ARCHITECTURE.md        ← design decisions, philosophy
│   ├── SCHEMA.md              ← full table definitions
│   ├── SCORING.md             ← risk score formula v1
│   └── FEEDS.md               ← per-feed specs, trust hierarchy, adapter contracts
├── app/
│   ├── api.py                 ← FastAPI Skills API
│   ├── skills.py              ← skill implementations
│   ├── scoring.py             ← scoring engine
│   └── scheduler.py           ← cron/job runner
├── sync/
│   ├── fetch_kev.py
│   ├── fetch_epss.py
│   ├── fetch_ghsa.py
│   ├── fetch_nvd.py            ← optional enrichment
│   ├── fetch_trivy.py
│   ├── fetch_vex.py
│   ├── fetch_vulnrichment.py
│   ├── trivy_adapter.py       ← Trivy DB isolation layer
│   └── exploit_adapter.py     ← go-exploitdb isolation layer
├── db/
│   ├── migrate.py             ← migration runner (run first)
│   └── core.db                ← main database
├── sql/
│   ├── schema.sql
│   ├── indexes.sql
│   └── migrations/            ← NNN_description.sql
└── config/
    └── settings.yaml
```

---

## Build order for new implementations

1. `sql/migrations/001_initial_schema.sql` + `db/migrate.py`
2. Core fetch jobs — KEV, EPSS, GHSA — each with retry/backoff + `fetch_log` writes
3. `sync/exploit_adapter.py` and `sync/trivy_adapter.py`
4. Trivy JSON importer before direct DB ingestion
5. `app/scoring.py` — implement v1 formula from `docs/SCORING.md`
6. `app/skills.py` + `app/api.py` — FastAPI Skills API
7. Tests
8. `data_freshness()` endpoint

---

## Skills API surface (target)

```python
find_vuln(vuln_id)
top_risks(limit)
has_exploit(vuln_id)
affected_assets(vuln_id)
recommend_patch_queue()
explain_asset_risk(hostname)
data_freshness()
```

---

## When to read docs/

| You are working on... | Read |
|---|---|
| Scoring logic / weights | `docs/SCORING.md` |
| Any fetch job or adapter | `docs/FEEDS.md` |
| Schema / migrations | `docs/SCHEMA.md` |
| Architecture decisions | `docs/ARCHITECTURE.md` |

For agent-assisted hot updates, review pending Cloudflare Zero Wire articles
using the bounded sub-agent workflow in docs/FEEDS.md (Cloudflare Zero Wire).
