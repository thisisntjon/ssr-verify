"""Standalone offline contract tests for Mod 1 (ssr-verify).

Verifies zero external dependencies, all 5 safety firewalls (canary, clock-date,
PII, URL/hash, license), OOXML scanning + SARIF 2.1.0 + ZIP-bomb guard,
SHA256SUMS tampering detection, overlay application, and SPDX license purity.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import re
import tempfile
import unittest
import zipfile
from pathlib import Path

from ssr_verify import __version__
from ssr_verify.checker import check_bundle
from ssr_verify.cli import main as cli_main
from ssr_verify.overlays import apply_overlay_file
from ssr_verify.receipts import build_receipts_index
from ssr_verify.schema import (
    BROWSECOMP_METADATA_ONLY_SUMMARIES,
    BROWSECOMP_WITHHELD_NOTICE,
    FORBIDDEN_HASH_KEYED_KEYS,
    build_frictionless_datapackage,
    format_hash_keyed_public_summary,
    scrub_clock_tokens,
    validate_errata_row,
    write_sha256sums,
)
from ssr_verify.spot_audit import score_spot_audit_packet, write_spot_audit_receipt
from ssr_verify.xlsx_scanner import _parse_cell_range, scan_path, scan_xlsx_bytes, to_sarif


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

    def test_07_version_parity_and_all_eight_forbidden_keys(self) -> None:
        pyproject = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
        m = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.M)
        self.assertIsNotNone(m)
        self.assertEqual(__version__, m.group(1))

        expected_keys = {
            "prompt",
            "problem",
            "question_text",
            "question_prompt",
            "gold_answer",
            "answer_text",
            "verbatim_prompt",
            "plaintext_answer",
        }
        self.assertEqual(FORBIDDEN_HASH_KEYED_KEYS, expected_keys)
        for key in sorted(expected_keys):
            bad = _valid_row(
                audit_id="gaia-audit-2026",
                canary_policy="hash_keyed_no_verbatim",
                metadata={key: "secret"},
            )
            errs = validate_errata_row(bad)
            self.assertTrue(any("Canary firewall blocked forbidden key" in e for e in errs), msg=f"missed {key}")

    def test_08_strict_canary_firewall_blocks_paraphrases_and_accepts_template(self) -> None:
        leaking_bc = _valid_row(
            erratum_id="SSR-2026-BC-0023",
            audit_id="browsecomp-audit-2026",
            domain="ai_benchmark",
            target_id="BC-0023",
            locator="row:23 (TV shows & movies)",
            severity="T1_CRITICAL",
            category="contradictory_false_constraint",
            action="exclude",
            summary="Gold answer <HASHED_GOLD> fails C4 on an actor clue.",
            evidence={
                "observed": "verdict=CONTRADICTORY_FALSE_CONSTRAINT | confidence=HIGH",
                "expected_or_rule": "canary-safe paraphrase: Identify the series...",
                "source_sha256": "a" * 63 + "b",
            },
            canary_policy="hash_keyed_no_verbatim",
            metadata={"row_index": 23, "topic": "TV shows & movies"},
        )
        # Non-strict mode passes structural schema; strict_canary MUST catch all leaks
        self.assertEqual(validate_errata_row(leaking_bc, strict_canary=False), [])
        strict_errs = validate_errata_row(leaking_bc, strict_canary=True)
        self.assertTrue(any("expected_or_rule" in e for e in strict_errs), msg=str(strict_errs))
        self.assertTrue(any("paraphrase/HASHED_GOLD" in e for e in strict_errs), msg=str(strict_errs))
        self.assertTrue(any("fixed entity-free summary template" in e for e in strict_errs), msg=str(strict_errs))

        clean_bc = dict(leaking_bc)
        clean_bc["summary"] = format_hash_keyed_public_summary(
            row_index=23,
            topic="TV shows & movies",
            category="contradictory_false_constraint",
            severity="T1_CRITICAL",
            confidence="HIGH",
        )
        clean_bc["evidence"] = {
            "observed": "verdict=CONTRADICTORY_FALSE_CONSTRAINT | confidence=HIGH",
            "source_sha256": "a" * 63 + "b",
        }
        self.assertEqual(validate_errata_row(clean_bc, strict_canary=True), [])

        # Live browsecomp v1.0.1 metadata-only format + withholding notice also passes strict_canary
        meta_only_bc = dict(leaking_bc)
        meta_only_bc["locator"] = "row:23"
        meta_only_bc["summary"] = BROWSECOMP_METADATA_ONLY_SUMMARIES["contradictory_false_constraint"]
        meta_only_bc["evidence"] = {
            "observed": "Audit classification: CONTRADICTORY_FALSE_CONSTRAINT; substantive_defect=true.",
            "expected_or_rule": BROWSECOMP_WITHHELD_NOTICE,
            "source_sha256": "a" * 63 + "b",
        }
        meta_only_bc["metadata"] = {"row_index": 23, "stratum": "B_targeted"}
        self.assertEqual(validate_errata_row(meta_only_bc, strict_canary=True), [])

        # Generic future hash_keyed_no_verbatim audit (e.g. GAIA test split) passes cleanly
        clean_gaia = _valid_row(
            erratum_id="SSR-2026-GAIA-001",
            audit_id="gaia-audit-2026",
            domain="ai_benchmark",
            target_id="gaia-001",
            locator="task_hash:abc123",
            severity="T1_CRITICAL",
            category="brittle_exact_match_grader",
            action="patch_harness",
            summary="Hash-keyed task fails numeric formatting equivalence under official scorer.",
            evidence={"observed": "format_mismatch=currency_symbol", "source_sha256": "c" * 63 + "d"},
            canary_policy="hash_keyed_no_verbatim",
        )
        self.assertEqual(validate_errata_row(clean_gaia, strict_canary=True), [])

    def test_09_spot_audit_gate_all_five_branches_and_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            ids = [f"item-{i}" for i in range(1, 11)]
            pkt = p / "SPOT_AUDIT_10.json"
            pkt.write_text(json.dumps({"seed": 20261212, "selected_ids": ids}) + "\n", encoding="utf-8")

            def make_md(verdicts: list[tuple[bool, bool, bool]]) -> Path:
                chunks = ["# Spot Audit Packet\n"]
                for idx, (iid, (c, b, o)) in enumerate(zip(ids, verdicts), 1):
                    chunks.append(f"## Item {idx}/10: `item={iid}`\n")
                    chunks.append(
                        f"- **Human spot-audit decision:** "
                        f"`[{'x' if c else ' '}] Confirm defect`  "
                        f"`[{'x' if b else ' '}] Downgrade to borderline`  "
                        f"`[{'x' if o else ' '}] Overturn to valid`  Notes: ____________\n"
                    )
                mp = p / f"pkt_{abs(hash(tuple(verdicts)))}.md"
                mp.write_text("\n".join(chunks), encoding="utf-8")
                return mp

            # 1. 0/10 unreviewed -> HOLD_INCOMPLETE (exit 2)
            r0 = score_spot_audit_packet(make_md([(False, False, False)] * 10), pkt)
            self.assertEqual((r0["gate_status"], r0["exit_code"], r0["reviewed_count"]), ("HOLD_INCOMPLETE", 2, 0))

            # 2. 10/10 confirmed -> PASS_UNLOCK_UPSTREAM (exit 0)
            r10 = score_spot_audit_packet(make_md([(True, False, False)] * 10), pkt)
            self.assertEqual((r10["gate_status"], r10["exit_code"], r10["confirmed_count"]), ("PASS_UNLOCK_UPSTREAM", 0, 10))

            # 3. 9/10 confirmed + 1 borderline -> PASS_UNLOCK_UPSTREAM (exit 0)
            r9 = score_spot_audit_packet(make_md([(True, False, False)] * 9 + [(False, True, False)]), pkt)
            self.assertEqual((r9["gate_status"], r9["exit_code"], r9["borderline_count"]), ("PASS_UNLOCK_UPSTREAM", 0, 1))

            # 4. 8/10 confirmed + 2 overturned -> FAIL_REQUIRES_REAUDIT (exit 1)
            r8 = score_spot_audit_packet(make_md([(True, False, False)] * 8 + [(False, False, True)] * 2), pkt)
            self.assertEqual((r8["gate_status"], r8["exit_code"], r8["overturned_count"]), ("FAIL_REQUIRES_REAUDIT", 1, 2))

            # 5. Double-checked item -> HOLD_AMBIGUOUS (exit 2)
            ra = score_spot_audit_packet(make_md([(True, True, False)] + [(True, False, False)] * 9), pkt)
            self.assertEqual((ra["gate_status"], ra["exit_code"], ra["ambiguous_count"]), ("HOLD_AMBIGUOUS", 2, 1))

            # Receipt writer enforces YYYY-MM-DD and finalized gate_status
            out_r = write_spot_audit_receipt(r9, p / "RECEIPT.json", reviewed_date="2026-12-12")
            saved = json.loads(out_r.read_text(encoding="utf-8"))
            self.assertEqual(saved["reviewed_date"], "2026-12-12")
            self.assertNotIn("exit_code", saved)
            with self.assertRaises(ValueError):
                write_spot_audit_receipt(r0, p / "BAD.json", reviewed_date="2026-12-12")

    def test_10_receipts_index_fail_closed_and_dates_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "demo-audit-2026"
            bdir.mkdir()
            (bdir / "summary.json").write_text(
                json.dumps({"audit_id": "demo-audit-2026", "release_version": "1.0.1", "verified_date": "2026-12-12"}) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            (bdir / "errata_rows.jsonl").write_text(
                json.dumps(_valid_row(audit_id="demo-audit-2026")) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            dp = build_frictionless_datapackage(
                bdir,
                name="demo-audit-2026",
                title="Demo Audit",
                description="Demo bundle",
                version="1.0.1",
                created_date="2026-12-12",
            )
            (bdir / "datapackage.json").write_text(json.dumps(dp, indent=2) + "\n", encoding="utf-8", newline="\n")
            write_sha256sums(bdir)

            idx = build_receipts_index([bdir], strict_canary=True)
            self.assertEqual(idx["schema_version"], "ssr-receipts-index-v1")
            self.assertEqual(idx["verifier_version"], __version__)
            self.assertEqual(idx["total_bundles"], 1)
            self.assertEqual(idx["total_rows"], 1)
            self.assertEqual(idx["bundles"][0]["release_url"], "https://github.com/thisisntjon/demo-audit-2026/releases/tag/v1.0.1")
            self.assertNotIn(str(bdir), json.dumps(idx))

            # Tamper -> receipts_index MUST fail closed
            (bdir / "errata_rows.jsonl").write_text(
                json.dumps(_valid_row(audit_id="demo-audit-2026", summary="Tampered.")) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            with self.assertRaises(ValueError):
                build_receipts_index([bdir], strict_canary=True)

    def test_11_xlsx_array_formula_siblings_not_mislabeled_c1(self) -> None:
        self.assertEqual(_parse_cell_range("A1"), [(1, 1, 1, 1)])
        self.assertEqual(_parse_cell_range("B2:C4"), [(2, 2, 4, 3)])
        self.assertEqual(_parse_cell_range("AA1:AB50"), [(1, 27, 50, 28)])
        self.assertEqual(_parse_cell_range("$C$4:$B$2"), [(2, 2, 4, 3)])
        self.assertEqual(_parse_cell_range("#REF!"), [])

        # Primary regression: anchor <f t="array" ref="B2:C4"> with sibling #REF! cells B3, C2, C4
        # lacking <f> tags MUST be classified as formula-driven (A1_BROKEN_REF), while isolated
        # pasted #REF! cell E5 outside the range MUST remain C1_PASTED_REF.
        array_xlsx = _make_xlsx(
            rows_xml=(
                '<row r="1">'
                '<c r="A1" t="e"><f t="array" ref="A1">SUM(#REF!)</f><v>#REF!</v></c>'
                '<c r="AA1"><f t="array" ref="AA1:AB50">INDEX(Sheet2!#REF!,ROW(1:50))</f><v>42</v></c>'
                "</row>"
                '<row r="2">'
                '<c r="A2" t="e"><v>#REF!</v></c>'
                '<c r="B2" t="e"><f t="array" ref="B2:C4">MMULT(A2:A4,#REF!)</f><v>#REF!</v></c>'
                '<c r="C2" t="e"><v>#REF!</v></c>'
                '<c r="D2" t="e"><f t="shared" ref="D2:D4" si="0">A2+#REF!</f><v>#REF!</v></c>'
                "</row>"
                '<row r="3">'
                '<c r="B3" t="e"><v>#REF!</v></c>'
                '<c r="D3" t="e"><f t="shared" si="0"/><v>#REF!</v></c>'
                "</row>"
                '<row r="4">'
                '<c r="C4" t="e"><v>#REF!</v></c>'
                '<c r="D4" t="e"><v>#REF!</v></c>'
                "</row>"
                '<row r="5"><c r="E5" t="e"><v>#REF!</v></c></row>'
                '<row r="50">'
                '<c r="AB50" t="e"><v>#REF!</v></c>'
                '<c r="AC50" t="e"><v>#REF!</v></c>'
                "</row>"
            )
        )
        res = scan_xlsx_bytes(array_xlsx, source_name="array_test.xlsx")
        self.assertTrue(res["zip_ok"])
        by_cell = {f["cell"]: f for f in res["findings"]}

        # Array anchor + siblings B3, C2, C4 + AA1:AB50 sibling AB50 + single-cell A1 + shared D2/D3/D4
        for formula_cell in ("A1", "B2", "C2", "B3", "C4", "AB50", "D2", "D3", "D4"):
            self.assertIn(formula_cell, by_cell, msg=f"missing finding for {formula_cell}")
            self.assertEqual(by_cell[formula_cell]["category"], "A1_BROKEN_REF", msg=formula_cell)
            self.assertTrue(by_cell[formula_cell]["has_formula"], msg=formula_cell)

        # Isolated pasted #REF! cells outside all formula ranges remain C1_PASTED_REF
        for pasted_cell in ("A2", "E5", "AC50"):
            self.assertIn(pasted_cell, by_cell, msg=f"missing finding for {pasted_cell}")
            self.assertEqual(by_cell[pasted_cell]["category"], "C1_PASTED_REF", msg=pasted_cell)
            self.assertFalse(by_cell[pasted_cell]["has_formula"], msg=pasted_cell)

        self.assertEqual(res["tier1_categories"], {"A1_BROKEN_REF": 9, "C1_PASTED_REF": 3})

        # Multi-sheet isolation: array ref on Sheet1 must NOT mask pasted #REF! on Sheet2!B3
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "xl/workbook.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/>'
                '<sheet name="Sheet2" sheetId="2" r:id="rId2"/></sheets></workbook>',
            )
            zf.writestr(
                "xl/_rels/workbook.xml.rels",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Target="worksheets/sheet1.xml"/>'
                '<Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>',
            )
            zf.writestr(
                "xl/worksheets/sheet1.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                '<row r="2"><c r="B2" t="e"><f t="array" ref="B2:C4">SUM(#REF!)</f><v>#REF!</v></c></row>'
                '<row r="3"><c r="B3" t="e"><v>#REF!</v></c></row>'
                "</sheetData></worksheet>",
            )
            zf.writestr(
                "xl/worksheets/sheet2.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                '<row r="3"><c r="B3" t="e"><v>#REF!</v></c></row>'
                "</sheetData></worksheet>",
            )
        multi_res = scan_xlsx_bytes(buf.getvalue(), source_name="multi_sheet.xlsx")
        sheet_findings = {(f["sheet"], f["cell"]): f["category"] for f in multi_res["findings"]}
        self.assertEqual(sheet_findings[("Sheet1", "B2")], "A1_BROKEN_REF")
        self.assertEqual(sheet_findings[("Sheet1", "B3")], "A1_BROKEN_REF")
        self.assertEqual(sheet_findings[("Sheet2", "B3")], "C1_PASTED_REF")

    def test_12_cli_error_hygiene_csv_bom_and_citation_parity(self) -> None:
        # 1. CLI error output must sanitize sensitive local user paths
        for bad_path in (
            r"C:\Users\alice_secret\private\missing_workbook.xlsx",
            "/home/alice_secret/private/missing_workbook.xlsx",
        ):
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                code = cli_main(["scan-xlsx", bad_path])
            self.assertEqual(code, 1)
            payload = json.loads(out_buf.getvalue())
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["error_type"], "FileNotFoundError")
            self.assertNotIn("alice_secret", payload["error"])
            self.assertNotIn(r"C:\Users", payload["error"])
            self.assertNotIn("/home/", payload["error"])
            self.assertIn("missing_workbook.xlsx", payload["error"])

        # 2. UTF-8 BOM on CSV must not hide forbidden column header under hash_keyed_no_verbatim
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td)
            hk_row = _valid_row(
                erratum_id="SSR-2026-GAIA-001",
                audit_id="gaia-audit-2026",
                domain="ai_benchmark",
                target_id="gaia-001",
                locator="task_hash:abc123",
                severity="T1_CRITICAL",
                category="brittle_exact_match_grader",
                action="patch_harness",
                summary="Hash-keyed task fails formatting equivalence.",
                evidence={"observed": "format_mismatch=currency", "source_sha256": "c" * 63 + "d"},
                canary_policy="hash_keyed_no_verbatim",
            )
            (bdir / "errata_rows.jsonl").write_text(json.dumps(hk_row) + "\n", encoding="utf-8", newline="\n")
            # Write UTF-8 BOM before forbidden first column header 'gold_answer'
            (bdir / "leaked.csv").write_bytes(b"\xef\xbb\xbfgold_answer,notes\nsecret,1\n")
            write_sha256sums(bdir)

            res = check_bundle(bdir, strict_canary=True)
            self.assertFalse(res["ok"])
            self.assertTrue(
                any("forbidden CSV header 'gold_answer'" in issue for issue in res["issues"]),
                msg=str(res["issues"]),
            )

        # 3. CITATION.cff and SARIF driver version match pyproject.toml and __version__
        root = Path(__file__).resolve().parents[1]
        cff_text = (root / "CITATION.cff").read_text(encoding="utf-8")
        m = re.search(r'^version:\s*"([^"]+)"', cff_text, re.M)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), __version__)
        sarif = to_sarif({"results": []})
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["version"], __version__)


if __name__ == "__main__":
    unittest.main()
