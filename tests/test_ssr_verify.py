"""Standalone offline contract tests for Mod 1 (ssr-verify).

Verifies zero external dependencies, all 5 safety firewalls (canary, clock-date,
PII, URL/hash, license), OOXML scanning + SARIF 2.1.0 + ZIP-bomb guard,
SHA256SUMS tampering detection, overlay application, and SPDX license purity.
"""

from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from ssr_verify.checker import check_bundle
from ssr_verify.overlays import apply_overlay_file
from ssr_verify.schema import (
    build_frictionless_datapackage,
    scrub_clock_tokens,
    validate_errata_row,
    write_sha256sums,
)
from ssr_verify.xlsx_scanner import scan_path, scan_xlsx_bytes, to_sarif


def _make_xlsx(rows_xml: str, shared_strings: list[str] | None = None, ext_links: list[str] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>',
        )
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>',
        )
        if shared_strings:
            si = "".join(f"<si><t>{s}</t></si>" for s in shared_strings)
            zf.writestr(
                "xl/sharedStrings.xml",
                f'<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">{si}</sst>',
            )
        if ext_links:
            for idx, tgt in enumerate(ext_links, 1):
                zf.writestr(
                    f"xl/externalLinks/_rels/externalLink{idx}.xml.rels",
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                    f'<Relationship Id="rId1" Target="{tgt}" TargetMode="External"/></Relationships>',
                )
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{rows_xml}</sheetData></worksheet>',
        )
    return buf.getvalue()


def _valid_row(**overrides) -> dict:
    base = {
        "erratum_id": "SSR-2026-XLSX-000001",
        "audit_id": "opensci-xlsx-errata-2026",
        "domain": "metascience",
        "target_id": "PMC13201132",
        "target_uri": "https://doi.org/10.3389/fpubh.2026.1778269",
        "locator": "Tabla Servicio REF!G3",
        "severity": "T1_DETERMINISTIC",
        "category": "A1_BROKEN_REF",
        "action": "flag_only",
        "summary": "Broken COUNTIF reference in clinical scoping table.",
        "evidence": {
            "observed": "#REF! from COUNTIF('DB Scoping'!#REF!,1)",
            "expected_or_rule": "OOXML cell t=e with live formula referencing deleted range",
            "source_md5": "bdc615728f21c86005b3eba7090d27a1",
            "verifier_cmd": "ssr-verify check-s3 PMC13201132.1/Table_2.XLSX --md5 bdc615728f21c86005b3eba7090d27a1",
        },
        "canary_policy": "public_verbatim",
        "license": "CC-BY-4.0",
        "verified_date": "2026-12-10",
    }
    base.update(overrides)
    return base


class TestSsrVerifyMod1(unittest.TestCase):
    def test_01_valid_row_and_five_firewalls(self) -> None:
        self.assertEqual(validate_errata_row(_valid_row()), [])

        # Firewall 1: Benchmark canary UUID (SHA-256 matched) & verbatim key block
        from ssr_verify import schema as ssr_schema

        synthetic_canary = "11111111-2222-3333-4444-555555555555"
        synthetic_hash = hashlib.sha256(synthetic_canary.encode("utf-8")).hexdigest()
        ssr_schema.FORBIDDEN_CANARY_SHA256S.add(synthetic_hash)
        try:
            bad_canary_guid = _valid_row(
                canary_policy="hash_keyed_no_verbatim",
                summary=f"Leaked {synthetic_canary} token",
            )
            self.assertTrue(any("Canary firewall" in e for e in validate_errata_row(bad_canary_guid)))
        finally:
            ssr_schema.FORBIDDEN_CANARY_SHA256S.discard(synthetic_hash)

        bad_canary_key = _valid_row(
            canary_policy="hash_keyed_no_verbatim",
            metadata={"gold_answer": "Secret Answer"},
        )
        self.assertTrue(any("Canary firewall" in e for e in validate_errata_row(bad_canary_key)))

        # Firewall 2: Clock-date policy blocks ISO clock times and HH:MM
        bad_iso_clock = _valid_row(summary="Checked at 2026-12-10T14:22:00Z on S3")
        self.assertTrue(any("Clock-date firewall" in e for e in validate_errata_row(bad_iso_clock)))

        bad_hhmm = _valid_row(summary="Meeting scheduled at 09:30 am")
        self.assertTrue(any("Clock-date firewall" in e for e in validate_errata_row(bad_hhmm)))
        self.assertEqual(scrub_clock_tokens("Checked 2026-12-10T14:22:00Z at 09:30 am"), "Checked 2026-12-10 at <time>")

        # Firewall 3: PII, grounding redirect, dummy hash
        bad_pii = _valid_row(summary=r"File located in C:\Users\alice\Desktop\supp.xlsx")
        self.assertTrue(any("PII firewall" in e for e in validate_errata_row(bad_pii)))

        bad_url = _valid_row(target_uri="https://vertexaisearch.cloud.google.com/grounding-api-redirect/xyz")
        self.assertTrue(any("URL firewall" in e for e in validate_errata_row(bad_url)))

        bad_hash = _valid_row(evidence={"observed": "#REF!", "source_sha256": "0" * 64})
        self.assertTrue(any("dummy source_sha256" in e for e in validate_errata_row(bad_hash)))

        # Firewall 4: License firewall rejects non-open licenses
        bad_lic = _valid_row(license="CC-BY-NC-ND")
        self.assertTrue(any("License firewall" in e for e in validate_errata_row(bad_lic)))

    def test_02_xlsx_scanner_faulty_vs_benign_and_sarif(self) -> None:
        faulty_bytes = _make_xlsx(
            rows_xml=(
                '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>'
                '<row r="2"><c r="A2" t="e"><f>SUM(#REF!)</f><v>#REF!</v></c>'
                '<c r="B2" t="e"><f>-Inf</f><v>#NAME?</v></c></row>'
                '<row r="3"><c r="A3" t="e"><f>NA()</f><v>#N/A</v></c>'
                '<c r="B3" t="e"><v>#NULL!</v></c></row>'
            ),
            shared_strings=["SumVal", "LogFC"],
            ext_links=[r"file:///C:/Users/secret_person/Desktop/raw.xlsx"],
        )
        res = scan_xlsx_bytes(faulty_bytes, source_name="faulty.xlsx")
        self.assertTrue(res["zip_ok"])
        self.assertEqual(res["tier1_error_cells"], 2)
        self.assertEqual(res["tier1_categories"], {"A1_BROKEN_REF": 1, "B1_R_INF_MANGLE": 1})
        # Benign NA() and SPSS static #NULL! excluded cleanly
        self.assertEqual(res["excluded_benign"].get("explicit_NA_sentinel"), 1)
        self.assertEqual(res["excluded_benign"].get("spss_static_NULL"), 1)
        # External link zero-PII fingerprinted
        self.assertEqual(res["external_link_count"], 1)
        self.assertNotIn("secret_person", json.dumps(res))

        # Benign-only workbook must produce 0 Tier-1 errors
        benign_bytes = _make_xlsx(
            rows_xml=(
                '<row r="1"><c r="A1" t="s"><v>0</v></c></row>'
                '<row r="2"><c r="A2" t="e"><f>NA()</f><v>#N/A</v></c></row>'
                '<row r="3"><c r="A3" t="e"><v>#NULL!</v></c></row>'
            ),
            shared_strings=["MissingCol"],
        )
        res_clean = scan_xlsx_bytes(benign_bytes, source_name="clean.xlsx")
        self.assertEqual(res_clean["tier1_error_cells"], 0)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "faulty.xlsx").write_bytes(faulty_bytes)
            (p / "clean.xlsx").write_bytes(benign_bytes)
            summary = scan_path(p)
            self.assertEqual(summary["files_scanned"], 2)
            self.assertEqual(summary["files_with_tier1_errors"], 1)
            sarif = to_sarif(summary)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 3)  # 2 Tier-1 + 1 ext-link hazard

    def test_03_zip_bomb_oversize_sheet_guard(self) -> None:
        tiny_bytes = _make_xlsx('<row r="1"><c r="A1"><v>1</v></c></row>')
        res = scan_xlsx_bytes(tiny_bytes, source_name="bomb.xlsx", max_sheet_xml_bytes=10)
        self.assertTrue(res["zip_ok"])
        self.assertEqual(res["skipped_oversize_sheets"], 1)
        self.assertEqual(res["total_cells"], 0)

    def test_04_bundle_check_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td)
            rows_p = bdir / "errata_rows.jsonl"
            rows_p.write_text(json.dumps(_valid_row()) + "\n", encoding="utf-8", newline="\n")
            dp = build_frictionless_datapackage(
                bdir,
                name="test-bundle",
                title="Test Bundle",
                description="Test errata package",
                created_date="2026-12-10",
            )
            (bdir / "datapackage.json").write_text(json.dumps(dp, indent=2) + "\n", encoding="utf-8")
            write_sha256sums(bdir)

            ok_res = check_bundle(bdir)
            self.assertTrue(ok_res["ok"], msg=str(ok_res))
            self.assertEqual(ok_res["rows_checked"], 1)
            self.assertEqual(ok_res["sha256_files_verified"], 2)

            # Tamper 1 byte -> check_bundle MUST fail immediately
            rows_p.write_text(json.dumps(_valid_row(summary="Tampered summary text.")) + "\n", encoding="utf-8")
            bad_res = check_bundle(bdir)
            self.assertFalse(bad_res["ok"])
            self.assertTrue(any("SHA256 mismatch" in i for i in bad_res["issues"]))

    def test_05_apply_overlay_exclude_and_rekey(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            ds = p / "dataset.jsonl"
            ov = p / "overlay.jsonl"
            out = p / "patched.jsonl"

            ds.write_text(
                "\n".join([
                    json.dumps({"question_id": "101", "answer": "A"}),
                    json.dumps({"question_id": "102", "answer": "B"}),
                    json.dumps({"question_id": "103", "answer": "C"}),
                ]) + "\n",
                encoding="utf-8",
            )
            ov.write_text(
                "\n".join([
                    json.dumps({"item_id": "101", "action": "exclude", "erratum_id": "E1"}),
                    json.dumps({"item_id": "102", "action": "rekey", "corrected_answer": "D", "erratum_id": "E2"}),
                ]) + "\n",
                encoding="utf-8",
            )
            stats = apply_overlay_file(ds, ov, out)
            self.assertEqual(stats, {"input_rows": 3, "excluded": 1, "rekeyed": 1, "flagged": 0, "output_rows": 2})
            patched = [json.loads(ln) for ln in out.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(patched[0]["question_id"], "102")
            self.assertEqual(patched[0]["answer"], "D")
            self.assertEqual(patched[1]["question_id"], "103")

    def test_06_spdx_zero_external_or_copyleft_deps(self) -> None:
        pyproject = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('license = {text = "MIT"}', pyproject)
        self.assertIn("dependencies = []", pyproject)
        src_dir = Path(__file__).resolve().parents[1] / "src"
        for py in src_dir.rglob("*.py"):
            code = py.read_text(encoding="utf-8")
            for forbidden in ("import statcheck", "from statcheck", "forensic_metascience_ai_toolkit"):
                self.assertNotIn(forbidden, code)


if __name__ == "__main__":
    unittest.main()
