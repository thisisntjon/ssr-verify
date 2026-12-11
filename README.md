# ssr-verify

Zero-dependency, MIT-licensed deterministic verifier, OOXML spreadsheet scanner, and benchmark overlay CLI for Simone Systems Research's **Open Empirical Errata Ledger**.

## Capabilities

1. **`ssr-verify check <bundle>`** (`<1s` offline): Verifies `SHA256SUMS.txt`, Frictionless `datapackage.json`, flat `errata-row.v1.schema.json`, and 5 safety firewalls (BrowseComp canary block, `YYYY-MM-DD` public clock-date gate, PII/redirect/dummy-hash gate, open-license firewall).
2. **`ssr-verify scan-xlsx <file_or_dir> [--sarif]`** (`~20ms/file`): Read-only stdlib OOXML scanner (zero macro execution, zero third-party packages) emitting JSON or SARIF 2.1.0 for editorial intake and GitHub Code Scanning.
3. **`ssr-verify check-s3 <s3_key> [--md5 <hex>]`** (`<1s` live): Streams any `CC BY` / `CC0` PMC Open Access workbook directly from AWS S3, verifies NLM MD5 integrity, and reports cell-level Tier-1 errata.
4. **`ssr-verify apply-overlay`**: Deterministically applies `exclude` and `rekey` benchmark overlays to local JSONL/JSON datasets.
5. **`ssr-verify make-datapackage`**: Emits Frictionless Data Package v2 `datapackage.json` and `SHA256SUMS.txt`.

## Quickstart (Python 3.11+, Zero External Dependencies)

```bash
pip install --no-deps -e .
python -m unittest discover -s tests -v

ssr-verify --pretty scan-xlsx path/to/supplement.xlsx
ssr-verify --pretty scan-xlsx path/to/dir --sarif
ssr-verify --pretty check path/to/release_bundle
ssr-verify --pretty check-s3 PMC13201132.1/Table_2.XLSX --md5 bdc615728f21c86005b3eba7090d27a1
```

## License

MIT (`dependencies = []`, zero GPL or PolyForm dependencies).
