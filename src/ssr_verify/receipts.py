"""Deterministic, fail-closed receipts-index.v1 generator across SSR Pillar 1 bundles.

Emits a public-safe, dates-only (YYYY-MM-DD), zero-local-path JSON manifest tying each
verified bundle's release version, license, row count, homepage/GitHub links, and exact
SHA-256 digests (SHA256SUMS.txt, datapackage.json, errata_rows.jsonl) for external review
and grant-citation parity.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Sequence

from ssr_verify import __version__
from ssr_verify.checker import check_bundle
from ssr_verify.schema import DATE_ONLY_RE, find_clock_violations, sha256_file


def build_receipts_index(
    bundle_dirs: Sequence[Path],
    *,
    strict_canary: bool = True,
    repo_owner: str = "thisisntjon",
    allow_failing: bool = False,
) -> dict[str, Any]:
    """Validate and aggregate Pillar 1 bundle directories into a receipts-index-v1 object."""
    if not bundle_dirs:
        raise ValueError("At least one bundle directory is required")

    entries: list[dict[str, Any]] = []
    max_date = "2026-01-01"
    total_rows = 0
    failed_bundles: list[str] = []

    for bdir in bundle_dirs:
        bpath = Path(bdir)
        chk = check_bundle(bpath, enforce_clock_policy=True, strict_canary=strict_canary)
        if not chk["ok"]:
            failed_bundles.append(f"{bpath.name}: {chk['issues'][0] if chk['issues'] else 'check failed'}")
            if not allow_failing:
                continue

        summary_p = bpath / "summary.json"
        dp_p = bpath / "datapackage.json"
        sums_p = bpath / "SHA256SUMS.txt"
        rows_p = bpath / "errata_rows.jsonl"

        summary = json.loads(summary_p.read_text(encoding="utf-8")) if summary_p.exists() else {}
        dp = json.loads(dp_p.read_text(encoding="utf-8")) if dp_p.exists() else {}

        audit_id = str(summary.get("audit_id") or dp.get("name") or bpath.name)
        version = str(summary.get("release_version") or dp.get("version") or "1.0.0")
        verified_date = str(summary.get("verified_date") or dp.get("created") or "")
        if not DATE_ONLY_RE.match(verified_date):
            raise ValueError(f"{audit_id}: verified_date must be YYYY-MM-DD, got {verified_date!r}")
        if verified_date > max_date:
            max_date = verified_date

        licenses = dp.get("licenses") or []
        lic_name = str(licenses[0].get("name")) if licenses and isinstance(licenses[0], dict) else "CC-BY-4.0"
        homepage = str(dp.get("homepage") or f"https://simoneresearch.com/errata/")
        repo_url = f"https://github.com/{repo_owner}/{audit_id}"
        release_url = f"{repo_url}/releases/tag/v{version}"

        row_count = int(chk["rows_checked"])
        total_rows += row_count

        entries.append(
            {
                "audit_id": audit_id,
                "release_version": version,
                "verified_date": verified_date,
                "license": lic_name,
                "row_count": row_count,
                "homepage": homepage,
                "repo_url": repo_url,
                "release_url": release_url,
                "sha256sums_sha256": sha256_file(sums_p) if sums_p.exists() else "",
                "datapackage_sha256": sha256_file(dp_p) if dp_p.exists() else "",
                "errata_rows_sha256": sha256_file(rows_p) if rows_p.exists() else "",
                "strict_canary_passed": bool(chk["ok"]),
            }
        )

    if failed_bundles and not allow_failing:
        raise ValueError("Fail-closed receipts-index aborted: " + "; ".join(failed_bundles))

    entries.sort(key=lambda e: e["audit_id"])
    payload: dict[str, Any] = {
        "schema_version": "ssr-receipts-index-v1",
        "verifier_version": __version__,
        "generated_date": max_date,
        "strict_canary": strict_canary,
        "total_bundles": len(entries),
        "total_rows": total_rows,
        "bundles": entries,
    }
    serialized = json.dumps(payload, ensure_ascii=False)
    clocks = find_clock_violations(serialized)
    if clocks:
        raise ValueError(f"Clock-date firewall violated in receipts-index output: {clocks[0]!r}")
    return payload
