"""Command-line interface for ssr-verify (zero external dependencies)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from ssr_verify.checker import check_bundle, verify_live_pmc_s3
from ssr_verify.overlays import apply_overlay_file
from ssr_verify.schema import build_frictionless_datapackage, write_sha256sums
from ssr_verify.xlsx_scanner import scan_path, to_sarif


def _emit(payload: Any, pretty: bool = False) -> None:
    if pretty:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(json.dumps(payload, ensure_ascii=False))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ssr-verify",
        description="Zero-dependency deterministic verifier, OOXML scanner, and benchmark overlay CLI.",
    )
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_chk = sub.add_parser("check", help="Verify bundle SHA256SUMS, datapackage.json, errata-row.v1 schema, and 5 firewalls (<1s offline).")
    p_chk.add_argument("target", type=Path, help="Bundle directory or errata_rows.jsonl file")
    p_chk.add_argument("--allow-clock-times", action="store_true", help="Disable YYYY-MM-DD public clock-date gate")

    p_s3 = sub.add_parser("check-s3", help="Live-verify one PMC CC-BY/CC0 workbook directly from AWS S3 (<1s).")
    p_s3.add_argument("s3_key", help="Exact s3://pmc-oa-opendata key, e.g. PMC13201132.1/Table_2.XLSX")
    p_s3.add_argument("--md5", default=None, help="Expected NLM MD5 hex digest")

    p_scan = sub.add_parser("scan-xlsx", help="Scan an .xlsx/.xlsm file or directory read-only (~20ms/file).")
    p_scan.add_argument("target", type=Path, help="File or directory to scan")
    p_scan.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 instead of summary JSON")
    p_scan.add_argument("--workers", type=int, default=8)
    p_scan.add_argument("--fail-on-error", action="store_true", help="Return exit code 2 if any Tier-1 errors are found")

    p_ov = sub.add_parser("apply-overlay", help="Apply a benchmark errata overlay (exclude/rekey) to a local JSONL/JSON dataset.")
    p_ov.add_argument("--dataset", type=Path, required=True)
    p_ov.add_argument("--overlay", type=Path, required=True)
    p_ov.add_argument("--out", type=Path, required=True)
    p_ov.add_argument("--id-field", default="question_id")
    p_ov.add_argument("--answer-field", default="answer")

    p_dp = sub.add_parser("make-datapackage", help="Generate Frictionless datapackage.json and SHA256SUMS.txt for a bundle.")
    p_dp.add_argument("bundle_dir", type=Path)
    p_dp.add_argument("--name", required=True)
    p_dp.add_argument("--title", required=True)
    p_dp.add_argument("--description", required=True)
    p_dp.add_argument("--version", default="1.0.0")
    p_dp.add_argument("--date", default="2026-12-10")

    args = parser.parse_args(argv)

    try:
        if args.cmd == "check":
            res = check_bundle(args.target, enforce_clock_policy=not args.allow_clock_times)
            _emit(res, pretty=args.pretty)
            return 0 if res["ok"] else 1

        if args.cmd == "check-s3":
            res = verify_live_pmc_s3(args.s3_key, expected_md5=args.md5)
            _emit(res, pretty=args.pretty)
            if args.md5 and not res["md5_match"]:
                return 20
            return 0

        if args.cmd == "scan-xlsx":
            res = scan_path(args.target, workers=args.workers)
            if args.sarif:
                _emit(to_sarif(res), pretty=args.pretty)
            else:
                _emit(res, pretty=args.pretty)
            if args.fail_on_error and res["files_with_tier1_errors"] > 0:
                return 2
            return 0

        if args.cmd == "apply-overlay":
            stats = apply_overlay_file(
                dataset_path=args.dataset,
                overlay_path=args.overlay,
                out_path=args.out,
                id_field=args.id_field,
                answer_field=args.answer_field,
            )
            _emit(stats, pretty=args.pretty)
            return 0

        if args.cmd == "make-datapackage":
            dp = build_frictionless_datapackage(
                bundle_dir=args.bundle_dir,
                name=args.name,
                title=args.title,
                description=args.description,
                version=args.version,
                created_date=args.date,
            )
            (args.bundle_dir / "datapackage.json").write_text(
                json.dumps(dp, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
            )
            sums = write_sha256sums(args.bundle_dir)
            _emit({"ok": True, "datapackage": str(args.bundle_dir / "datapackage.json"), "sha256sums": str(sums)}, pretty=args.pretty)
            return 0
    except Exception as exc:
        _emit({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, pretty=args.pretty)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
