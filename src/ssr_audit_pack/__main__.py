"""CLI entry point for `ssr-audit-pack`."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .packager import AuditMetadata, package_errata_v1_bundle, verify_bundle_integrity


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ssr-audit-pack",
        description="Package SSR Pillar 1 errata-row.v1 audits into Apache Parquet, Croissant 1.1, and SHA-256 manifests.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pack = sub.add_parser("errata-v1", help="Package an errata-row.v1 JSONL bundle.")
    p_pack.add_argument("--rows", type=Path, required=True, help="Path to errata_rows.jsonl")
    p_pack.add_argument("--out-dir", type=Path, required=True, help="Output directory")
    p_pack.add_argument("--slug", required=True, help="Kebab-case audit slug (e.g. mmlu-pro)")
    p_pack.add_argument("--name", required=True, help="Dataset display name")
    p_pack.add_argument("--description", required=True, help="Dataset description (no em dashes)")
    p_pack.add_argument("--published-date", required=True, help="Strict YYYY-MM-DD date")
    p_pack.add_argument("--version", default="1.0.0", help="Semantic version")
    p_pack.add_argument("--license", default="CC-BY-4.0", help="CC-BY-4.0 | CC0 | MIT | Apache-2.0")
    p_pack.add_argument("--base-url", default="", help="Override canonical https://simoneresearch.com/errata/<slug>/")
    p_pack.add_argument("--derived-from", default="", help="Upstream dataset URL for prov:wasDerivedFrom")
    p_pack.add_argument("--summary", type=Path, default=None, help="Optional summary.json")
    p_pack.add_argument("--overlay", type=Path, default=None, help="Optional overlay JSONL")

    p_verify = sub.add_parser("verify", help="Verify SHA-256 and public-safety integrity of a packaged bundle.")
    p_verify.add_argument("bundle_dir", type=Path, help="Packaged bundle directory")

    args = parser.parse_args(argv)
    if args.cmd == "errata-v1":
        meta = AuditMetadata(
            slug=args.slug,
            name=args.name,
            description=args.description,
            published_date=args.published_date,
            version=args.version,
            license_id=args.license,
            base_url=args.base_url,
            derived_from=args.derived_from,
        )
        res = package_errata_v1_bundle(
            rows_jsonl=args.rows,
            out_dir=args.out_dir,
            meta=meta,
            summary_json=args.summary,
            overlay_jsonl=args.overlay,
        )
        print(json.dumps(res, indent=2))
        return 0

    verified = verify_bundle_integrity(args.bundle_dir)
    print(json.dumps({"verified_files": len(verified), "hashes": verified}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
