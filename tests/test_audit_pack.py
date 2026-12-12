"""Unit tests for vendored optional `ssr_audit_pack` (.[pack] extra)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

try:
    import pandas as pd
    import pyarrow  # noqa: F401

    HAS_PACK_DEPS = True
except ImportError:
    pd = None  # type: ignore[assignment]
    HAS_PACK_DEPS = False


def _sample_row(canary_policy: str = "public_verbatim", **overrides) -> dict:
    row = {
        "erratum_id": "SSR-2026-MMLUPRO-8300",
        "audit_id": "mmlu-pro-audit-2026",
        "domain": "ai_benchmark",
        "target_id": "8300",
        "target_uri": "https://huggingface.co/datasets/TIGER-Lab/MMLU-Pro",
        "locator": "qid:8300 (math)",
        "severity": "T1_CRITICAL",
        "category": "wrong_gold_answer",
        "action": "exclude",
        "summary": "Stirling number S(10, 4) equals 34105, not keyed 26335.",
        "evidence": {
            "observed": "Keyed option 26335 omits S(9, 4) = 7770.",
            "expected_or_rule": "S(10, 4) = 34105 via SymPy stirling(10, 4, kind=2).",
            "verifier_cmd": 'python -m ssr_sympy_verifier "stirling2(10, 4)" "34105"',
            "primary_urls": ["https://dlmf.nist.gov/26.8"],
        },
        "canary_policy": canary_policy,
        "license": "CC-BY-4.0",
        "verified_date": "2026-12-10",
        "metadata": {"category": "math", "tier": "contested"},
    }
    row.update(overrides)
    return row


@unittest.skipUnless(HAS_PACK_DEPS, "Optional [pack] extra (pandas, pyarrow) not installed")
class TestSsrAuditPack(unittest.TestCase):
    def test_errata_v1_roundtrip_parquet_croissant_and_sha256(self) -> None:
        from ssr_audit_pack import (
            AuditMetadata,
            package_errata_v1_bundle,
            verify_bundle_integrity,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rows_file = root / "errata_rows.jsonl"
            rows_file.write_text(
                "\n".join(
                    [
                        json.dumps(_sample_row()),
                        json.dumps(
                            _sample_row(
                                erratum_id="SSR-2026-BC-0023",
                                audit_id="browsecomp-audit-2026",
                                target_id="bc-0023",
                                canary_policy="hash_keyed_no_verbatim",
                                metadata={"row_index": 23, "answer_sha256": "a" * 64},
                            )
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            summary_file = root / "summary.json"
            summary_file.write_text(
                json.dumps({"verified_date": "2026-12-10", "confirmed_defects_raw": 2}),
                encoding="utf-8",
            )
            overlay_file = root / "overlay_sample.jsonl"
            overlay_file.write_text(
                json.dumps({"target_id": "8300", "action": "exclude"}) + "\n",
                encoding="utf-8",
            )

            out_dir = root / "dist"
            meta = AuditMetadata(
                slug="mmlu-pro",
                name="SSR-MMLU-Pro-Audit-2026",
                description="Stratified forensic audit of TIGER-Lab/MMLU-Pro (n=200).",
                published_date="2026-12-10",
                derived_from="https://huggingface.co/datasets/TIGER-Lab/MMLU-Pro",
            )
            res = package_errata_v1_bundle(
                rows_jsonl=rows_file,
                out_dir=out_dir,
                meta=meta,
                summary_json=summary_file,
                overlay_jsonl=overlay_file,
            )

            self.assertEqual(res["row_count"], 2)
            df = pd.read_parquet(out_dir / "mmlu_pro_errata.parquet")
            self.assertEqual(len(df), 2)
            self.assertEqual(list(df["erratum_id"]), ["SSR-2026-MMLUPRO-8300", "SSR-2026-BC-0023"])

            croissant = json.loads((out_dir / "croissant.json").read_text(encoding="utf-8"))
            self.assertEqual(croissant["conformsTo"], "http://mlcommons.org/croissant/1.1")
            self.assertEqual(croissant["url"], "https://simoneresearch.com/errata/mmlu-pro/")
            self.assertEqual(len(croissant["distribution"]), 4)

            verified = verify_bundle_integrity(out_dir)
            self.assertEqual(len(verified), 5)

    def test_canary_firewall_rejects_plaintext_keys(self) -> None:
        from ssr_audit_pack import AuditMetadata, package_errata_v1_bundle

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = _sample_row(
                canary_policy="hash_keyed_no_verbatim",
                metadata={"question_prompt": "leaked prompt text"},
            )
            rows_file = root / "errata_rows.jsonl"
            rows_file.write_text(json.dumps(bad) + "\n", encoding="utf-8")
            meta = AuditMetadata(
                slug="browsecomp",
                name="BrowseComp-Test",
                description="Canary test.",
                published_date="2026-12-10",
            )
            with self.assertRaisesRegex(ValueError, "Canary firewall"):
                package_errata_v1_bundle(rows_file, root / "out", meta)

    def test_public_date_and_local_path_firewalls(self) -> None:
        from ssr_audit_pack import AuditMetadata

        with self.assertRaisesRegex(ValueError, "YYYY-MM-DD"):
            AuditMetadata(
                slug="gaia",
                name="GAIA-Test",
                description="Date check.",
                published_date="2026-12-10T14:30:00Z",
            ).validate()

        with self.assertRaisesRegex(ValueError, "Local machine path"):
            AuditMetadata(
                slug="gaia",
                name="GAIA-Test",
                description="Built at C:\\Users\\dev\\secret.",
                published_date="2026-12-10",
            ).validate()

        with self.assertRaisesRegex(ValueError, "Em dash"):
            AuditMetadata(
                slug="gaia",
                name="GAIA-Test",
                description="Contains an em dash \u2014 forbidden.",
                published_date="2026-12-10",
            ).validate()


if __name__ == "__main__":
    unittest.main()
