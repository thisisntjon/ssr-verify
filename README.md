# ssr-verify

Zero-dependency, MIT-licensed deterministic verifier, OOXML spreadsheet scanner, and benchmark overlay CLI for Simone Systems Research's **Open Empirical Errata Ledger**.

## Capabilities

1. **`ssr-verify check <bundle> [--strict-canary]`** (`<1s` offline): Verifies `SHA256SUMS.txt`, Frictionless `datapackage.json`, flat `errata-row.v1.schema.json`, and 5 safety firewalls (8-key hash-keyed canary block, optional `--strict-canary` allowlist check, `YYYY-MM-DD` public clock-date gate, PII/redirect/dummy-hash gate, open-license firewall).
2. **`ssr-verify scan-xlsx <file_or_dir> [--sarif]`** (`~20ms/file`): Read-only stdlib OOXML scanner (zero macro execution, zero third-party packages) emitting JSON or SARIF 2.1.0 for editorial intake and GitHub Code Scanning.
3. **`ssr-verify check-s3 <s3_key> [--md5 <hex>]`** (`<1s` live): Streams any `CC BY` / `CC0` PMC Open Access workbook directly from AWS S3, verifies NLM MD5 integrity, and reports cell-level Tier-1 errata.
4. **`ssr-verify apply-overlay`**: Deterministically applies `exclude` and `rekey` benchmark overlays to local JSONL/JSON datasets.
5. **`ssr-verify make-datapackage`**: Emits Frictionless Data Package v2 `datapackage.json` and `SHA256SUMS.txt`.
6. **`ssr-verify spot-audit <SPOT_AUDIT.md> <SPOT_AUDIT.json>`**: Deterministic human pre-upstream filing gate (`>=9/10` default) emitting `YYYY-MM-DD` JSON receipts.
7. **`ssr-verify receipts-index <bundle_dir...>`**: Fail-closed `ssr-receipts-index-v1` manifest aggregating verified bundle hashes and release URLs (dates-only, zero local paths).
8. **`ssr-audit-pack` (optional `.[pack]` extra)**: Vendored MIT Apache Parquet, MLCommons Croissant 1.1, and byte-verified `SHA256SUMS.txt` packager (`pip install -e ".[pack]"`).

## Quickstart (Python 3.11+, Zero External Dependencies)

```bash
pip install --no-deps -e .
python -m unittest discover -s tests -v

ssr-verify --pretty scan-xlsx path/to/supplement.xlsx
ssr-verify --pretty scan-xlsx path/to/dir --sarif > report.sarif.json
ssr-verify --pretty check --strict-canary path/to/release_bundle
ssr-verify --pretty spot-audit SPOT_AUDIT_10.md SPOT_AUDIT_10.json
ssr-verify --pretty receipts-index bundle_a bundle_b --out receipts-index.json
ssr-verify --pretty check-s3 PMC13201132.1/Table_2.XLSX --md5 bdc615728f21c86005b3eba7090d27a1
```

Optional Parquet + Croissant 1.1 packager:

```bash
pip install -e ".[pack]"
ssr-audit-pack --help
```

## License

MIT (core `ssr-verify` keeps `dependencies = []`, zero GPL or PolyForm dependencies).

## v1.1.1 export correction

The hash-keyed schema and optional packager reject the same eight forbidden prompt/answer keys, case-insensitively and at nested depths. The BrowseComp assembler uses a fixed metadata-and-prose allowlist rather than trying to redact answers out of free-form rationales. It exports v1.0.1 and refuses to overwrite an existing release directory.

Key and token checks do not establish general paraphrase detection. The BrowseComp export boundary prevents those source fields from being copied; neither the schema nor the generator independently verifies an audit judgment. The release assembler needs pandas only for its spreadsheet-audit branch, not for BrowseComp.
