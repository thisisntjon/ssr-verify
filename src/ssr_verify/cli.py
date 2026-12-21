"""Command-line interface for ssr-verify (zero external dependencies)."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from ssr_verify import __version__
from ssr_verify.checker import check_bundle, verify_live_pmc_s3
from ssr_verify.overlays import apply_overlay_file
from ssr_verify.receipts import build_receipts_index
from ssr_verify.schema import build_frictionless_datapackage, redact_pii, write_sha256sums
from ssr_verify.spot_audit import score_spot_audit_packet, write_spot_audit_receipt
from ssr_verify.xlsx_scanner import scan_path, to_sarif

_WIN_DRIVE_PATH_RE = re.compile(r"(?<![A-Za-z0-9_:/\\])[A-Za-z]:[/\\][^\s'\",;)\]}]+")


def _safe_basename(raw_path: str) -> str:
    parts = [p for p in re.split(r"[/\\]+", str(raw_path).strip()) if p]
    return redact_pii(parts[-1]) if parts else "<path>"


def _sanitize_error_text(text: str) -> str:
    clean = redact_pii(text)
    return _WIN_DRIVE_PATH_RE.sub(lambda m: _safe_basename(m.group(0)), clean)


def _format_cli_error(exc: Exception) -> dict[str, Any]:
    err_type = type(exc).__name__
    if isinstance(exc, json.JSONDecodeError):
        msg = f"{err_type}: {exc.msg} (line {exc.lineno}, column {exc.colno})"
    elif isinstance(exc, UnicodeDecodeError):
        msg = f"{err_type}: {exc.reason} (byte {exc.start})"
    elif isinstance(exc, OSError):
        detail = exc.strerror or _sanitize_error_text(str(exc))
        names = [_safe_basename(str(fn)) for fn in (exc.filename, exc.filename2) if fn]
        if names:
            msg = f"{err_type}: {detail} ({', '.join(names)})"
        else:
            msg = f"{err_type}: {_sanitize_error_text(str(exc))}"
    else:
        msg = f"{err_type}: {_sanitize_error_text(str(exc))}"
    return {"ok": False, "error_type": err_type, "error": msg}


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
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_chk = sub.add_parser(
        "check",
        help="Verify bundle SHA256SUMS, datapackage.json, errata-row.v1 schema, and 5 firewalls (<1s offline).",
    )
    p_chk.add_argument("target", type=Path, help="Bundle directory or errata_rows.jsonl file")
    p_chk.add_argument("--allow-clock-times", action="store_true", help="Disable YYYY-MM-DD public clock-date gate")
    p_chk.add_argument(
        "--strict-canary",
        action="store_true",
        help="Enforce strict entity-free template and zero-paraphrase firewall on hash_keyed_no_verbatim rows",
    )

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

    p_sa = sub.add_parser(
        "spot-audit",
        help="Score a human spot-audit markdown checklist against its pinned JSON packet (>=9/10 pre-upstream gate).",
    )
    p_sa.add_argument("markdown", type=Path, help="Path to SPOT_AUDIT_10.md")
    p_sa.add_argument("packet_json", type=Path, help="Path to SPOT_AUDIT_10.json")
    p_sa.add_argument("--pass-min", type=int, default=None, help="Minimum confirmed count to pass (default 9)")
    p_sa.add_argument("--write-receipt", type=Path, default=None, help="Write finalized JSON receipt to path")
    p_sa.add_argument("--reviewed-date", default="", help="Strict YYYY-MM-DD review date required with --write-receipt")

    p_ri = sub.add_parser(
        "receipts-index",
        help="Validate Pillar 1 bundle directories and emit a public-safe receipts-index-v1 JSON manifest.",
    )
    p_ri.add_argument("bundle_dirs", nargs="+", type=Path, help="One or more Pillar 1 bundle directories")
    p_ri.add_argument("--out", type=Path, default=None, help="Write receipts-index JSON to file")
    p_ri.add_argument("--repo-owner", default="thisisntjon", help="GitHub owner for repo/release URLs")
    p_ri.add_argument("--no-strict-canary", action="store_true", help="Disable --strict-canary check during indexing")

    args = parser.parse_args(argv)

    try:
        if args.cmd == "check":
            res = check_bundle(
                args.target,
                enforce_clock_policy=not args.allow_clock_times,
                strict_canary=args.strict_canary,
            )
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
            _emit(
                {
                    "ok": True,
                    "datapackage": str(args.bundle_dir / "datapackage.json"),
                    "sha256sums": str(sums),
                },
                pretty=args.pretty,
            )
            return 0

        if args.cmd == "spot-audit":
            scored = score_spot_audit_packet(args.markdown, args.packet_json, pass_min=args.pass_min)
            if args.write_receipt is not None:
                write_spot_audit_receipt(scored, args.write_receipt, reviewed_date=args.reviewed_date)
                scored["receipt_written"] = str(args.write_receipt)
            _emit(scored, pretty=args.pretty)
            return int(scored["exit_code"])

        if args.cmd == "receipts-index":
            payload = build_receipts_index(
                args.bundle_dirs,
                strict_canary=not args.no_strict_canary,
                repo_owner=args.repo_owner,
            )
            if args.out is not None:
                args.out.write_text(
                    json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                    newline="\n",
                )
            _emit(payload, pretty=args.pretty)
            return 0
    except Exception as exc:
        _emit(_format_cli_error(exc), pretty=args.pretty)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
