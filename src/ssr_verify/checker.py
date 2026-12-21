"""<1s offline bundle integrity verifier and optional live AWS S3 MD5 verifier."""

from __future__ import annotations

import csv
import json
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from ssr_verify import __version__
from ssr_verify.schema import (
    FORBIDDEN_HASH_KEYED_KEYS,
    contains_forbidden_canary,
    find_clock_violations,
    redact_pii,
    sha256_file,
    validate_errata_row,
)
from ssr_verify.xlsx_scanner import scan_xlsx_bytes

S3_BASE = "https://pmc-oa-opendata.s3.amazonaws.com"


def check_bundle(
    bundle_path: Path,
    enforce_clock_policy: bool = True,
    strict_canary: bool = False,
) -> dict[str, Any]:
    """Verify an errata bundle directory (or single JSON/JSONL file) offline in <1s.

    Checks:
      1. SHA256SUMS.txt exact cryptographic match for every listed file
      2. Frictionless datapackage.json resource sizes and hashes
      3. errata-row.v1 schema + all 5 safety firewalls (canary, clock-date, PII, URL/hash, license)
    """
    issues: list[str] = []
    sha_checked = 0
    dp_checked = 0
    rows_checked = 0

    if bundle_path.is_file():
        return _check_single_file(
            bundle_path,
            enforce_clock_policy=enforce_clock_policy,
            strict_canary=strict_canary,
        )

    if not bundle_path.is_dir():
        return {"ok": False, "issues": [f"Bundle path does not exist: {redact_pii(str(bundle_path))}"]}

    # 1. Verify SHA256SUMS.txt if present
    sums_path = bundle_path / "SHA256SUMS.txt"
    if sums_path.exists():
        for lineno, line in enumerate(sums_path.read_text(encoding="utf-8-sig").splitlines(), 1):
            s = line.strip()
            if not s:
                continue
            parts = s.split(None, 1)
            if len(parts) != 2:
                issues.append(f"SHA256SUMS.txt:{lineno} malformed line")
                continue
            expected_hex, rel_name = parts[0].lower(), parts[1].strip()
            fpath = bundle_path / rel_name
            if not fpath.exists():
                issues.append(f"SHA256SUMS missing file: {rel_name}")
                continue
            actual_hex = sha256_file(fpath)
            sha_checked += 1
            if actual_hex != expected_hex:
                issues.append(f"SHA256 mismatch on {rel_name}: expected={expected_hex[:12]} actual={actual_hex[:12]}")
    else:
        issues.append("SHA256SUMS.txt not found in bundle directory")

    # 2. Verify Frictionless datapackage.json if present
    dp_path = bundle_path / "datapackage.json"
    if dp_path.exists():
        try:
            dp = json.loads(dp_path.read_text(encoding="utf-8-sig"))
            if enforce_clock_policy:
                clocks = find_clock_violations(json.dumps(dp))
                if clocks:
                    issues.append(f"datapackage.json clock-date violation: {clocks[0]!r}")
            for res in dp.get("resources") or []:
                rel = res.get("path", "")
                fpath = bundle_path / rel
                if not fpath.exists():
                    issues.append(f"datapackage.json missing resource: {rel}")
                    continue
                dp_checked += 1
                if res.get("bytes") is not None and fpath.stat().st_size != int(res["bytes"]):
                    issues.append(f"datapackage.json size mismatch on {rel}")
                h_decl = str(res.get("hash") or "")
                if h_decl.startswith("sha256:"):
                    if sha256_file(fpath) != h_decl.split(":", 1)[1].lower():
                        issues.append(f"datapackage.json sha256 mismatch on {rel}")
        except Exception as exc:
            issues.append(f"datapackage.json parse error: {type(exc).__name__}")

    # 3. Validate all errata_rows*.jsonl files
    has_hash_keyed = False
    for jf in sorted(bundle_path.glob("errata_rows*.jsonl")):
        sub_issues, sub_rows, sub_hk = _collect_file_issues(
            jf,
            enforce_clock_policy=enforce_clock_policy,
            strict_canary=strict_canary,
        )
        rows_checked += sub_rows
        has_hash_keyed = has_hash_keyed or sub_hk
        issues.extend(sub_issues)

    # 4. Global canary sweep across ALL text/json/csv files in bundle (utf-8-sig strips BOM)
    for fpath in sorted(bundle_path.rglob("*")):
        if not fpath.is_file() or fpath.suffix.lower() not in (".json", ".jsonl", ".csv", ".md", ".txt"):
            continue
        if fpath.stat().st_size > 20 * 1024 * 1024:
            continue
        rel = fpath.relative_to(bundle_path).as_posix()
        txt = fpath.read_text(encoding="utf-8-sig", errors="ignore")
        if contains_forbidden_canary(txt):
            issues.append(f"Canary firewall detected forbidden GUID in {rel}")
        if has_hash_keyed and fpath.suffix.lower() == ".csv":
            with fpath.open("r", encoding="utf-8-sig", newline="", errors="ignore") as cfh:
                header = next(csv.reader(cfh), [])
            for col in header:
                if col.strip().lower() in FORBIDDEN_HASH_KEYED_KEYS:
                    issues.append(
                        f"Canary firewall blocked forbidden CSV header {col.strip()!r} in {rel} under hash_keyed_no_verbatim"
                    )

    return {
        "ok": len(issues) == 0,
        "bundle": str(bundle_path),
        "sha256_files_verified": sha_checked,
        "datapackage_resources_verified": dp_checked,
        "rows_checked": rows_checked,
        "issues": issues[:50],
        "total_issues": len(issues),
    }


def _collect_file_issues(
    path: Path,
    enforce_clock_policy: bool = True,
    strict_canary: bool = False,
) -> tuple[list[str], int, bool]:
    issues: list[str] = []
    rows_checked = 0
    has_hash_keyed = False
    if path.suffix.lower() == ".jsonl":
        for lineno, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
            s = line.strip()
            if not s:
                continue
            try:
                row = json.loads(s)
            except json.JSONDecodeError as exc:
                issues.append(f"{path.name}:{lineno} malformed JSON: {exc.msg} (col {exc.colno})")
                continue
            rows_checked += 1
            if isinstance(row, dict) and row.get("canary_policy") == "hash_keyed_no_verbatim":
                has_hash_keyed = True
            for err in validate_errata_row(
                row,
                enforce_clock_policy=enforce_clock_policy,
                strict_canary=strict_canary,
            ):
                issues.append(f"{path.name}:{lineno} ({row.get('erratum_id', '?')}): {err}")
    elif path.suffix.lower() == ".json":
        obj = json.loads(path.read_text(encoding="utf-8-sig"))
        rows = obj if isinstance(obj, list) else obj.get("rows", [obj])
        for idx, row in enumerate(rows):
            rows_checked += 1
            if isinstance(row, dict) and row.get("canary_policy") == "hash_keyed_no_verbatim":
                has_hash_keyed = True
            for err in validate_errata_row(
                row,
                enforce_clock_policy=enforce_clock_policy,
                strict_canary=strict_canary,
            ):
                issues.append(f"{path.name}[{idx}]: {err}")
    else:
        issues.append(f"Unsupported single-file format: {path.suffix}")
    return issues, rows_checked, has_hash_keyed


def _check_single_file(
    path: Path,
    enforce_clock_policy: bool = True,
    strict_canary: bool = False,
) -> dict[str, Any]:
    issues, rows_checked, _ = _collect_file_issues(
        path,
        enforce_clock_policy=enforce_clock_policy,
        strict_canary=strict_canary,
    )
    return {
        "ok": len(issues) == 0,
        "bundle": str(path),
        "sha256_files_verified": 0,
        "datapackage_resources_verified": 0,
        "rows_checked": rows_checked,
        "issues": issues[:50],
        "total_issues": len(issues),
    }


def verify_live_pmc_s3(s3_key: str, expected_md5: str | None = None, timeout_s: float = 30.0) -> dict[str, Any]:
    """Stream one PMC CC-BY/CC0 workbook live from AWS S3 via stdlib urllib and verify MD5 + OOXML."""
    encoded = urllib.parse.quote(s3_key, safe="/")
    url = f"{S3_BASE}/{encoded}"
    req = urllib.request.Request(url, headers={"User-Agent": f"ssr-verify/{__version__}"})
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        raw = resp.read()
    scan = scan_xlsx_bytes(raw, source_name=s3_key)
    md5_match = (scan["md5"] == expected_md5.lower()) if expected_md5 else None
    return {
        "s3_key": s3_key,
        "expected_md5": expected_md5,
        "actual_md5": scan["md5"],
        "md5_match": md5_match,
        "zip_ok": scan["zip_ok"],
        "tier1_error_cells": scan["tier1_error_cells"],
        "tier1_categories": scan["tier1_categories"],
        "sample_findings": scan["findings"][:10],
        "hazards": scan["hazards"][:10],
    }
