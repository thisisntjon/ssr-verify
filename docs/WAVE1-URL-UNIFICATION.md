# Wave 1 URL Unification Plan (`/errata/*`)

**Date:** 2026-12-11  
**Scope:** Consolidating Pillar 1 routes from PR #724 (`feat/errata-ledger`), PR #722 (`feat/browsecomp-audit`), and PR #726 (`feat/mmlu-pro-forensics-atlas`) under `/errata/*` without colliding on shared shell files.

## 1. Canonical Route Map

| Audit | Legacy / Feature PR Route | Canonical Wave 1 Route | Consolidation Strategy |
| :--- | :--- | :--- | :--- |
| Hub | PR #724 `/errata/` | `/errata/` | Ship via PR #724 (isolated, zero shared-shell edits). |
| Unified Explorer | PR #724 `/errata/explorer/` | `/errata/explorer/` | Ship via PR #724 (`5,508` rows, `14,817` lookup keys, `2.42 KB` gz JS). |
| OpenSci-XLSX (2026) | PR #724 `/errata/opensci-xlsx/` | `/errata/opensci-xlsx/` | Ship via PR #724 (includes 2024-2025 PLOS OSI v11 cross-join). |
| BrowseComp (2026) | PR #722 `/research/browsecomp-audit/` | `/errata/browsecomp/` | Merge PR #724 base dossier first; then lift PR #722's interactive explorer (`browsecomp-explorer.js`, `2,399 B` gz) + artifact endpoint (`[artifact].ts`) into `/errata/browsecomp/` and add 301 redirect `/research/browsecomp-audit/* -> /errata/browsecomp/` (drop PR #722's `evidence/index.astro` and `llms*.txt.ts` edits for Leader integration). |
| MMLU-Pro (2026) | PR #726 `/evidence/mmlu-pro-audit/` | `/errata/mmlu-pro/` | Merge PR #724 base dossier first; then lift PR #726's rich interactive forensics atlas (`mmlu-pro-audit.js`, `3,719 B` gz) + Parquet/Croissant downloads into `/errata/mmlu-pro/` and add 301 redirect `/evidence/mmlu-pro-audit/* -> /errata/mmlu-pro/` (drop PR #726's `evidence/index.astro` edit for Leader integration). |
| LiveCodeBench (2026) | PR #724 `/errata/livecodebench/` | `/errata/livecodebench/` | Base dossier live in PR #724; LiveCodeBench agent extends dossier or updates `livecodebench-audit-2026` bundle conforming to `ERRATA-INGEST-CONTRACT.md`. |
| GAIA (incoming) | New | `/errata/gaia/` | GAIA agent conforms bundle to `errata-row.v1.schema.json` (`hash_keyed_no_verbatim` for test split), registers in `build-errata-shards.mjs`, and adds `/errata/gaia/`. |

## 2. Measured Budget Verification (Site Limits: 80 KB HTML+CSS, 8.6 KB / 8,806 B gzip Initial JS)

Measured directly against `dist/client` (`BaseHead` shared scripts = `3,178 B` gzip: `fragment-navigation.js` `1,223 B` + `arrival-replay.js` `160 B` + `PeekabooHead` `1,795 B`):

| Script / Page | Raw Bytes | Gzip Bytes | Combined w/ BaseHead (gz) | Status vs 8,806 B Budget |
| :--- | :---: | :---: | :---: | :--- |
| `errata-explorer.js` (PR #724) | `5,441 B` | `2,420 B` | `5,598 B` | **PASS** (`3,208 B` headroom) |
| `mmlu-pro-audit.js` (PR #726) | `12,107 B` | `3,719 B` | `~6,897 B` *(unminified source)* | **PASS** (`~1,909 B` headroom; smaller once bundled; no lazy-load required) |
| `browsecomp-explorer.js` (PR #722) | `6,418 B` | `2,399 B` | `~5,577 B` *(unminified source)* | **PASS** (`~3,229 B` headroom) |
| `/errata/explorer/` HTML + `errata.css` | `40,075 + 8,152 = 48,227 B` | `11,111 B` | N/A | **PASS** vs `81,920 B` (80 KB) raw HTML+CSS budget |
