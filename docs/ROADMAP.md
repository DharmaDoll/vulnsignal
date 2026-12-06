# ROADMAP.md

現在の改修方針と受け入れ条件は[脆弱性推薦の改修計画書](RECOMMENDATION_PLAN.md)を参照。

追加情報源：[Vulnerability Lookup連携計画書](VULNERABILITY_LOOKUP_PLAN.md)。初回30件の補完取得・差分評価は実装済み。期間・テーマ・件数でローカルの対象を絞り、依頼された個別調査時だけVLで補完する。通常検索への自動呼び出し、定期化、本番DB・ランキングへの反映は行わない。

## Previous feed feasibility phase

The current phase is feed feasibility and local data quality. The goal is to prove that each source can provide useful, normalized vulnerability signals before building a heavier API or scoring layer.

Key decisions:

- CVE Program is the canonical CVE reference backbone.
- NVD is optional enrichment, not a blocker for MVP ingestion.
- GHSA is a core feed.
- Trivy's primary path is advisory JSON/vuln-list; the compiled DB is optional backfill only and stays out of the default refresh flow.
- The local `aquasecurity/vuln-list` mirror is the normal source for package-range and fixed-version lookups; keep it available unless you have explicitly chosen to drop that capability.
- VEX `not_affected` excludes items from rankings.
- Assets start as CSV import, including coarse technology observations like OS / framework / middleware.
- Feed quality should be judged with simple per-feed metrics and a combined operational assessment.

## Task Plan

|Status|Task|Exit criteria|
|---|---|---|
|Done|Initial schema and migration runner|`db/migrate.py` creates `core.db` with core tables and indexes|
|Done|Core fetch foundation|Common fetch/cache/log/signal helpers exist and write `fetch_log`|
|Done|KEV sample ingestion|Small KEV fetch writes `kev` signals|
|Done|EPSS bulk CSV ingestion|EPSS fetcher reads FIRST bulk CSV and upserts `epss_current`|
|Done|GHSA sample ingestion|Small GHSA fetch writes `enrichment` and `package_advisory` signals|
|Done|Trivy JSON importer|Sample advisory JSON produces `package_advisory` signals through `sync/trivy_adapter.py`|
|Done|Trivy DB importer (optional)|Compiled Trivy DB can produce `enrichment` signals through `sync/trivy_adapter.py` when explicitly requested, but it is not part of the default refresh workflow|
|Done|Feed quality summary|A local command reports simple feed metrics from `core.db`|
|Done|go-exploitdb adapter|All go-exploitdb access goes through `sync/exploit_adapter.py` with schema validation|
|Done|go-exploitdb sample ingestion|Sample import writes `exploit` signals and records source URL/type when available|
|Done|go-exploitdb refresh wrapper|Local command wraps `go-exploitdb fetch` and validates resulting SQLite schema|
|Done|Trivy vuln-list fetcher|Fetch selected JSON trees from `aquasecurity/vuln-list` and pass them through `sync/trivy_adapter.py`|
|Done|GHSA pagination fix|Remove the sample-style row cap and fetch GHSA through full pagination or incremental updates|
|Done|Vulnrichment ingestion|Sample import writes severity/CVSS/summary enrichment without overwriting higher-trust data|
|Done|Asset CSV importer|CSV import creates or updates `assets` and `asset_observations` with conservative defaults|
|Done|Minimal scoring/ranking|v1 scoring works from latest signals and ranking excludes VEX `not_affected`|
|Done|Hot web intel signal|`hot` signals can be appended from RSS/article-feed discovery, resolved against `core.db`, and refreshed after the main ingest|
|Deferred|Minimal Skills API|Keep the CLI contract and scoring layer stable first; revisit HTTP surfaces later if needed|

## Simple Feed Quality Metrics

Each feed should report:

- `rows_fetched`
- `signals_written`
- `vuln_id_coverage`
- `required_field_coverage`
- `duplicate_rate`
- `last_success_at`
- `staleness_status`

These metrics are intentionally simple. The final data quality judgment should combine them with manual inspection of representative samples.

Note: `rows_fetched` is currently returned by fetch commands but is not persisted in `fetch_log` yet.

High-volume current-state feeds should not append every row to `signals`. EPSS uses `epss_current`; `signals` should only receive material EPSS events later.

## Trivy Data Acquisition Plan

Trivy source data is available through two paths:

1. Raw advisory JSON from `aquasecurity/vuln-list`.
2. Compiled Trivy DB cache for direct vendor-normalized lookup.

Current implementation:

- reads from a local checkout or unpacked archive of `aquasecurity/vuln-list`
- reads from a local Trivy DB cache directory containing `trivy.db` and `metadata.json`
- starts with selected JSON targets only: `alpine`, `debian`, `ubuntu`, `ghsa`, `glad`, `go`, and `osv`
- sends all Trivy-shaped data through `sync/trivy_adapter.py`
- writes package advisory signals from Trivy JSON, keeps vuln-list package history out of `core.db`, and writes vulnerability enrichment from Trivy DB to `core.db`
- reports field coverage for `ecosystem`, `package_name`, `affected_versions`, and `fixed_version`
- the local DB acquisition steps are documented in `docs/FEEDS.md`

Day 1 interpretation:

- `vuln-list` is the primary Trivy path; the compiled DB is optional unless scanner-aligned metadata becomes the bottleneck.
- If the main job is to match against existing assets, Trivy JSON and other scanner-aligned feeds can be enough to start.
- Keep `vuln-list` as the default Trivy advisory path; use the compiled DB only as a quality-improvement backfill when needed.
- Current judgment on OSV coverage: the `aquasecurity/vuln-list` `osv` target is sufficient for now, so a separate `OSV.dev` ingest is not a priority until coverage or freshness becomes a measurable gap.

All direct Trivy DB access stays inside `sync/trivy_adapter.py` and the dedicated Trivy DB dump helper under `cmd/trivydbdump/`. It is not part of the default refresh workflow.

## Open Questions

- Whether GHSA `unreviewed` advisories should be included after reviewed advisories are stable.
- Whether GHSA should be fetched as full pagination or updated incrementally by `updated_at`.
- Routine refresh currently fetches all go-exploitdb source families through the wrapper; the remaining question is whether to trim that set later for cost reasons.
- Whether internal override should eventually become the highest-trust severity source.

## go-exploitdb Verification Notes

On 2026-05-06, `go-exploitdb fetch exploitdb` was verified with the v0.7.0 command installed under `/tmp`.

Observed results:

- `exploitdb` source fetched 60,578 Offensive Security records.
- 30,862 records had CVE IDs and were importable as `exploit` signals.
- SQLite tables included `exploits`, `fetch_meta`, `documents`, `offensive_securities`, `shell_codes`, `papers`, and `ghdbs`.
- `fetch_meta.schema_version` was `3`.

Routine refresh still needs a decision on whether to fetch only `exploitdb` or also `awesomepoc`, `githubrepos`, `inthewild`, and `nuclei`.

## go-exploitdb Insights

The current go-exploitdb behavior suggests the following:

- The database is not a single-purpose CVE table; it stores multiple source families, so adapter boundaries need to remain narrow.
- The CVE-linked subset is materially smaller than the raw Offensive Security feed, which matters for refresh cost and downstream signal density.
- `fetch_meta` is the stable place to read schema version from current builds.
- The current wrapper fetches all go-exploitdb source families by default, but the downstream import only keeps CVE-linked rows. The source set can still be trimmed later if refresh cost becomes a problem.
