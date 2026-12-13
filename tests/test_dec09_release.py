"""DEC-09 regression checks use synthetic payloads, never benchmark items."""
import copy
import hashlib
import importlib.util
import json
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from ssr_verify import __version__
from ssr_verify.schema import FORBIDDEN_HASH_KEYED_KEYS, validate_errata_row

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("release_bundles", ROOT / "scripts/build_release_bundles.py")
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
KEYS = {"prompt", "problem", "question_text", "gold_answer", "answer_text", "verbatim_prompt", "question_prompt", "plaintext_answer"}


def item(verdict="CONTRADICTORY_FALSE_CONSTRAINT"):
    return {"id":"BC-0001", "row_index":1, "stratum":"A_probability", "topic":"SYNTHETIC-ENTITY-X",
            "problem_sha256":hashlib.sha256(b"synthetic question").hexdigest(),
            "answer_sha256":hashlib.sha256(b"synthetic answer").hexdigest(),
            "gold_answer":"SYNTHETIC-ANSWER-X", "prompt_summary_canary_safe":"SYNTHETIC-PARAPHRASE-X",
            "error_taxonomy":{"primary_verdict":verdict,"substantive_defect":True,
                "verdict_rationale":"SYNTHETIC-RATIONALE-X", "all_defect_tags":["SYNTHETIC-TAG-X"],
                "confidence":"SYNTHETIC-CONFIDENCE-X"}}


class ReleaseBoundary(unittest.TestCase):
    def test_package_versions_match(self):
        self.assertEqual(tomllib.loads((ROOT/"pyproject.toml").read_text())["project"]["version"], __version__)
        self.assertRegex(__version__, r"^\d+\.\d+\.\d+$")

    def test_eight_forbidden_keys_case_insensitive_nested(self):
        self.assertEqual(FORBIDDEN_HASH_KEYED_KEYS, KEYS)
        for key in KEYS:
            for spelling in (key, key.upper(), key.title()):
                with self.subTest(key=spelling):
                    row=B.browsecomp_public_row(item())
                    row["metadata"]["nested"]=[{spelling:"synthetic payload"}]
                    self.assertTrue(any("Canary firewall" in e for e in validate_errata_row(row)))

    def test_freeform_source_payloads_cannot_change_public_row(self):
        original=item()
        changed=copy.deepcopy(original)
        for name in ("topic","gold_answer","prompt_summary_canary_safe"):
            changed[name]="COMPLETELY-DIFFERENT-SECRET"
        changed["error_taxonomy"].update(verdict_rationale="NEW-SECRET",all_defect_tags=["NEW-SECRET"],confidence="NEW-SECRET")
        row=B.browsecomp_public_row(original)
        self.assertEqual(row,B.browsecomp_public_row(changed))
        text=json.dumps(row)
        self.assertNotIn("SYNTHETIC-",text)
        self.assertNotIn("NEW-SECRET",text)
        self.assertNotIn("topic",row["metadata"])
        self.assertEqual(row["locator"],"row:1")
        self.assertEqual(row["evidence"]["source_sha256"],original["problem_sha256"])
        self.assertEqual(validate_errata_row(row),[])

    def test_all_classifications_and_valid_exclusion(self):
        for verdict in B.BROWSECOMP_CATEGORY_SUMMARIES:
            row=B.browsecomp_public_row(item(verdict))
            self.assertEqual(row["action"],"patch_harness" if verdict=="BRITTLE_EXACT_MATCH_GRADER" else "exclude")
            self.assertEqual(row["category"],verdict.lower())
            self.assertEqual(validate_errata_row(row),[])
        self.assertIsNone(B.browsecomp_public_row(item("VERIFIED_VALID")))

    def test_unknown_classification_and_untyped_identifiers_refuse_export(self):
        changes=[("id","BC-0001 private entity"),("row_index","1 clue"),("stratum","private clue"),("answer_sha256","0"*64)]
        for key,value in changes:
            with self.subTest(key=key):
                source=item(); source[key]=value
                with self.assertRaises(ValueError): B.browsecomp_public_row(source)
        with self.assertRaises(ValueError): B.browsecomp_public_row(item("UNREVIEWED-SECRET"))

    def test_aggregate_fields_cannot_carry_source_text(self):
        for value in ("SYNTHETIC-SECRET", {"text":"SYNTHETIC-SECRET"}, ["SYNTHETIC-SECRET"], True, float("nan"), float("inf"), -1, 101):
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(ValueError): B._browsecomp_percentage(value)
        self.assertEqual(B._browsecomp_percentage(51.9),51.9)

    def test_complete_generator_artifact_and_existing_directory_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            work=Path(tmp)/"work"; data=work/"browsecomp-audit-2026/data"; data.mkdir(parents=True)
            (data/"audit_100_public.json").write_text(json.dumps({"items":[item(),item("VERIFIED_VALID")]}))
            stats={"population_horvitz_thompson_from_stratum_a":{name:{"rate_pct":50,"ci95_low_pct":40,"ci95_high_pct":60} for name in ("any_defect","substantive_defect")}}
            (data/"audit_summary_stats.json").write_text(json.dumps(stats))
            out=Path(tmp)/"release"
            with patch.object(B,"WORKSPACE_ROOT",work),patch.object(B,"RELEASE_ROOT",out):
                result=B.build_browsecomp()
                self.assertTrue(result["ok"],result)
                self.assertEqual(result["rows_checked"],1)
                bundle=out/"browsecomp-audit-2026-v1.0.1"
                self.assertEqual(json.loads((bundle/"datapackage.json").read_text())["version"],"1.0.1")
                for p in bundle.iterdir():
                    self.assertNotIn("SYNTHETIC-",p.read_text(),p.name)
                before={p.name:p.read_bytes() for p in bundle.iterdir()}
                with self.assertRaises(FileExistsError): B.build_browsecomp()
                self.assertEqual(before,{p.name:p.read_bytes() for p in bundle.iterdir()})

    @unittest.skipUnless(importlib.util.find_spec("pandas") and importlib.util.find_spec("pyarrow"),"optional pack dependencies absent")
    def test_packager_has_same_case_insensitive_eight_key_boundary(self):
        from ssr_audit_pack.packager import _flatten_errata_v1_row
        for key in KEYS:
            for spelling in (key,key.upper(),key.title()):
                with self.subTest(key=spelling):
                    row=B.browsecomp_public_row(item()); row["metadata"]["nested"]=[{spelling:"synthetic payload"}]
                    with self.assertRaisesRegex(ValueError,"Canary firewall"):
                        _flatten_errata_v1_row(row)
