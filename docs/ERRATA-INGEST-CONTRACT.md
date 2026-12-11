# Frozen Contract: `errata-row.v1` Ingestion & `/errata/explorer/` Shard Spec

**Status:** Frozen for Wave 1 (`2026-12-11`)  
**Canonical JSON Schema:** `schemas/errata-row.v1.schema.json` (`$id: https://simoneresearch.com/schemas/errata-row.v1.schema.json`)  
**Target consumers:** LiveCodeBench agent, GAIA agent, BrowseComp/MMLU-Pro integrators, and `scripts/tools/build-errata-shards.mjs` in `thisisntjon/simoneresearch`.

## 1. Required Release Bundle Layout

Every audit bundle ingested by `ssr-verify check` and `build-errata-shards.mjs` MUST ship a directory `<audit_id>-v<major>.<minor>.<patch>/` containing:

- `errata_rows.jsonl`: UTF-8 LF newline-delimited JSON, one `errata-row.v1` object per line (`additionalProperties: false`).
- `summary.json`: Calendar dates only (`verified_date: "YYYY-MM-DD"`), population/sample counts, CIs, and headline metrics.
- `overlay_<slug>.jsonl` *(required for AI benchmark audits)*: Drop-in `exclude` / `rekey` / `patch_harness` actions keyed by `target_id`.
- `BENIGN_EXCLUSIONS.md`, `AI_COLOPHON.md`, `DISPUTED.md`, `CITATION.cff`, `LICENSE` (canonical SPDX `CC-BY-4.0` legalcode), `LICENSE-CODE.txt` (`MIT`).
- `datapackage.json` (Frictionless Data Package v2) and `SHA256SUMS.txt` (LF bytes, pinned via `.gitattributes` `*.csv -text` / `*.json -text` / `*.jsonl -text`).

## 2. Frozen `errata-row.v1` Field Contract

| Field | Type / Enum | Constraints |
| :--- | :--- | :--- |
| `erratum_id` | `string` (4-120) | Globally unique ID, e.g. `SSR-2026-GAIA-001`, `SSR-2026-LCB-1883_B` |
| `audit_id` | `string` (3-80) | Kebab-case slug matching bundle directory prefix (e.g. `gaia-audit-2026`, `livecodebench-audit-2026`) |
| `domain` | `enum` | `metascience` \| `ai_benchmark` \| `digital_preservation` |
| `target_id` | `string` (1-120) | Upstream item identifier (DOI/PMC ID, question ID, problem slug, or hash-keyed row ID) |
| `target_uri` | `string` (1-300) | Canonical upstream HTTPS dataset/DOI URL (no grounding redirect URLs) |
| `locator` | `string` (1-200) | Exact cell/sheet or item locator (e.g. `qid:1883_B (codeforces)`, `task_id:abc... (level 2)`) |
| `severity` | `enum` | `T1_DETERMINISTIC` \| `T1_CRITICAL` \| `T2_SUBSTANTIVE` \| `T2_HAZARD` \| `T3_MINOR` |
| `category` | `string` (2-80) | Snake_case defect class (aggregated into explorer dropdown facets) |
| `action` | `enum` | `exclude` \| `rekey` \| `patch_harness` \| `flag_only` \| `retract_alert` |
| `summary` | `string` (4-400) | Plain-English defect description; zero em dashes; zero verbatim prompts/gold for canary-gated benchmarks |
| `evidence` | `object` | Required: `observed` (1-400). Optional: `expected_or_rule` (<=300), `source_md5` (32 hex), `source_sha256` (64 hex), `verifier_cmd` (<=300), `primary_urls` (<=8 URLs) |
| `canary_policy` | `enum` | `public_verbatim` \| `hash_keyed_no_verbatim` (MANDATORY for BrowseComp and any held-out/gated benchmark such as GAIA test split) |
| `license` | `enum` | `CC-BY-4.0` \| `CC0` \| `MIT` \| `Apache-2.0` |
| `verified_date` | `string` | Strict `YYYY-MM-DD` (zero clock times or timezones) |
| `metadata` | `object` *(optional)* | Audit-specific structured keys (`platform`, `difficulty`, `version_slice`, `level`, `row_index`, `answer_sha256`, `doi`, `journal`) |

## 3. Five Hard Safety Firewalls (Enforced by `ssr-verify check` & `build-errata-shards.mjs`)

1. **Canary / Anti-Contamination Firewall:** Under `hash_keyed_no_verbatim`, keys `prompt`, `problem`, `question_text`, `question_prompt`, `gold_answer`, `answer_text`, `verbatim_prompt`, `plaintext_answer` are hard-rejected. Known canary UUIDs are rejected via SHA-256 token matching (never stored verbatim).
2. **Public Dates-Only Firewall (`public-date-policy.mjs`):** Zero ISO clock timestamps (`YYYY-MM-DDTHH:MM...`), zero `HH:MM` tokens, and zero `am`/`pm` strings anywhere in `public/errata/data/**/*.json`.
3. **PII / Drive-Path / Redirect / Dummy-Hash Firewall:** Blocks `/Users/`, Windows drive paths (`[A-Za-z]:\`), SharePoint `/personal/`, `@gmail.com`, grounding redirect URLs, and repeated-digit dummy hashes.
4. **Open-License Firewall:** Only `CC-BY-4.0`, `CC0`, `MIT`, or `Apache-2.0`.
5. **Cryptographic Parity:** Every file in `SHA256SUMS.txt` and `datapackage.json` must match byte-for-byte.

## 4. Onboarding a New Audit (LiveCodeBench v1.1 / GAIA) into `/errata/explorer/`

1. Validate bundle locally with zero issues: `PYTHONPATH=src python -m ssr_verify check path/to/<audit_id>-v1.0.0`.
2. Add one entry to `BUNDLES` in `scripts/tools/build-errata-shards.mjs` (`shard_mode: 'single'` for <=500 rows; `'chunked'` with `chunk_size: 250` for >500 rows) and map `metadata` fields + lookup aliases (e.g. `gaia:<task_id>`).
3. Run `node scripts/tools/build-errata-shards.mjs --releases-dir <dir>` to emit:
   - `public/errata/data/manifest.json`
   - `public/errata/data/bench-<slug>.json` (or chunked shards)
   - `public/errata/data/lookup/<00..ff>.json` (256 SHA-256 2-hex prefix buckets for O(1) same-origin lookup)
   - `src/data/errata-summary.json` (build-time stats + pre-rendered no-JS flagship rows)
4. Verify `node --test test/unit/errata-ledger.test.mjs`, `npm.cmd run check`, and `node scripts/checks/predeploy-guard.mjs`.
