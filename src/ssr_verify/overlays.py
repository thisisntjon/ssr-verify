"""Native drop-in benchmark overlay applier (lm-eval-harness / Inspect AI / JSONL)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_overlay(overlay_path: Path) -> dict[str, dict[str, Any]]:
    """Load an errata overlay (JSONL or JSON) keyed by string item_id."""
    text = overlay_path.read_text(encoding="utf-8").strip()
    if not text:
        return {}
    if overlay_path.suffix.lower() == ".jsonl":
        entries = [json.loads(ln) for ln in text.splitlines() if ln.strip()]
    else:
        obj = json.loads(text)
        entries = obj if isinstance(obj, list) else (obj.get("items") or obj.get("overrides") or [])

    out: dict[str, dict[str, Any]] = {}
    for row in entries:
        key = str(row.get("item_id") or row.get("target_id") or row.get("question_id") or row.get("qid") or "").strip()
        if key:
            out[key] = row
    return out


def apply_overlay_records(
    dataset_rows: list[dict[str, Any]],
    overlay_map: dict[str, dict[str, Any]],
    id_field: str = "question_id",
    answer_field: str = "answer",
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Apply exclude / rekey / flag_only overlay rules deterministically to benchmark records."""
    kept: list[dict[str, Any]] = []
    stats = {"input_rows": len(dataset_rows), "excluded": 0, "rekeyed": 0, "flagged": 0, "output_rows": 0}

    for row in dataset_rows:
        item_id = str(row.get(id_field, "")).strip()
        rule = overlay_map.get(item_id)
        if not rule:
            kept.append(dict(row))
            continue

        action = str(rule.get("action") or "flag_only").strip()
        if action == "exclude":
            stats["excluded"] += 1
            continue
        new_row = dict(row)
        if action == "rekey" and rule.get("corrected_answer") is not None:
            new_row[answer_field] = rule["corrected_answer"]
            new_row["ssr_errata_action"] = "rekey"
            new_row["ssr_erratum_id"] = rule.get("erratum_id", "")
            stats["rekeyed"] += 1
        else:
            new_row["ssr_errata_action"] = action
            new_row["ssr_erratum_id"] = rule.get("erratum_id", "")
            stats["flagged"] += 1
        kept.append(new_row)

    stats["output_rows"] = len(kept)
    return kept, stats


def apply_overlay_file(
    dataset_path: Path,
    overlay_path: Path,
    out_path: Path,
    id_field: str = "question_id",
    answer_field: str = "answer",
) -> dict[str, int]:
    """Apply an overlay file to a JSONL/JSON dataset file and write patched JSONL output."""
    text = dataset_path.read_text(encoding="utf-8").strip()
    if dataset_path.suffix.lower() == ".jsonl":
        rows = [json.loads(ln) for ln in text.splitlines() if ln.strip()]
    else:
        obj = json.loads(text)
        rows = obj if isinstance(obj, list) else obj.get("items", [])

    ov = load_overlay(overlay_path)
    patched, stats = apply_overlay_records(rows, ov, id_field=id_field, answer_field=answer_field)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as fh:
        for row in patched:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    return stats
