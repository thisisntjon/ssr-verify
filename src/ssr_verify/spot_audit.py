"""Generalized deterministic human spot-audit gate (zero third-party dependencies).

Compatible with 08-mmlu-pro's SPOT_AUDIT_10.md / SPOT_AUDIT_10.json format and
any Pillar 1 pre-upstream filing checklist using `qid=`, `id=`, or `item=` headers.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ssr_verify.schema import DATE_ONLY_RE, sha256_file

DEFAULT_PASS_MIN = 9

ITEM_HEAD_RE = re.compile(r"^## Item (\d+)/(\d+): `(?:qid|id|item)=([^`]+)`")
DECISION_LINE_RE = re.compile(r"^- \*\*Human spot-audit decision:\*\* (.+)$")
CHECK_RE = re.compile(
    r"`\[([ xX])\] (Confirm defect|Downgrade to borderline|Overturn to valid)`"
)


def _extract_expected_ids(packet: dict[str, Any]) -> list[str]:
    if "selected_qids" in packet:
        return [str(q) for q in packet["selected_qids"]]
    if "selected_ids" in packet:
        return [str(q) for q in packet["selected_ids"]]
    if "items" in packet and isinstance(packet["items"], list):
        return [str(it.get("id") or it.get("question_id") or it.get("item_id")) for it in packet["items"]]
    raise ValueError("Packet JSON must include 'selected_qids', 'selected_ids', or 'items'")


def score_spot_audit_packet(
    md_path: Path,
    json_path: Path,
    pass_min: int | None = None,
) -> dict[str, Any]:
    """Score a completed human spot-audit markdown checklist against its pinned JSON packet."""
    packet = json.loads(json_path.read_text(encoding="utf-8"))
    expected_ids = _extract_expected_ids(packet)
    total_items = len(expected_ids)
    if total_items == 0:
        raise ValueError("Spot-audit packet contains zero expected items")

    min_confirmed = DEFAULT_PASS_MIN if pass_min is None else int(pass_min)
    if min_confirmed < 1 or min_confirmed > total_items:
        raise ValueError(f"pass_min={min_confirmed} must be between 1 and {total_items}")

    lines = md_path.read_text(encoding="utf-8").splitlines()
    results: list[dict[str, Any]] = []
    current_slot: int | None = None
    current_id: str | None = None

    for line in lines:
        m_head = ITEM_HEAD_RE.match(line)
        if m_head:
            current_slot = int(m_head.group(1))
            current_id = m_head.group(3).strip()
            continue
        m_dec = DECISION_LINE_RE.match(line)
        if m_dec and current_id is not None:
            raw_line = m_dec.group(1)
            ticks = CHECK_RE.findall(raw_line)
            chosen = [label for mark, label in ticks if mark.strip().lower() == "x"]
            if len(chosen) > 1:
                verdict = "AMBIGUOUS_MULTI_CHECK"
            elif len(chosen) == 1:
                verdict = chosen[0]
            else:
                verdict = "UNREVIEWED"
            notes_match = re.search(r"Notes:\s*(.*)$", raw_line)
            notes = notes_match.group(1).strip() if notes_match else ""
            if notes and set(notes) == {"_"}:
                notes = ""
            results.append(
                {
                    "slot": current_slot,
                    "item_id": current_id,
                    "verdict": verdict,
                    "notes": notes,
                }
            )
            current_id = None

    found_ids = [r["item_id"] for r in results]
    if found_ids != expected_ids:
        raise ValueError(f"Item ID mismatch between MD and JSON: {found_ids} != {expected_ids}")

    confirmed = sum(1 for r in results if r["verdict"] == "Confirm defect")
    borderline = sum(1 for r in results if r["verdict"] == "Downgrade to borderline")
    overturned = sum(1 for r in results if r["verdict"] == "Overturn to valid")
    unreviewed = sum(1 for r in results if r["verdict"] == "UNREVIEWED")
    ambiguous = sum(1 for r in results if r["verdict"] == "AMBIGUOUS_MULTI_CHECK")
    reviewed = total_items - unreviewed - ambiguous

    if ambiguous > 0:
        gate_status = "HOLD_AMBIGUOUS"
        exit_code = 2
    elif unreviewed > 0:
        gate_status = "HOLD_INCOMPLETE"
        exit_code = 2
    elif confirmed >= min_confirmed:
        gate_status = "PASS_UNLOCK_UPSTREAM"
        exit_code = 0
    else:
        gate_status = "FAIL_REQUIRES_REAUDIT"
        exit_code = 1

    return {
        "receipt_version": "spot-audit-receipt-v1",
        "source_packet_sha256": sha256_file(json_path),
        "source_markdown_sha256": sha256_file(md_path),
        "seed": packet.get("seed"),
        "total_items": total_items,
        "reviewed_count": reviewed,
        "confirmed_count": confirmed,
        "borderline_count": borderline,
        "overturned_count": overturned,
        "unreviewed_count": unreviewed,
        "ambiguous_count": ambiguous,
        "pass_threshold": min_confirmed,
        "gate_status": gate_status,
        "exit_code": exit_code,
        "items": results,
    }


def write_spot_audit_receipt(
    scored: dict[str, Any],
    out_path: Path,
    reviewed_date: str,
) -> Path:
    """Persist a finalized spot-audit JSON receipt with strict YYYY-MM-DD dating."""
    if not DATE_ONLY_RE.match(reviewed_date):
        raise ValueError(f"reviewed_date must be YYYY-MM-DD (no clock time), got {reviewed_date!r}")
    if scored["gate_status"] not in ("PASS_UNLOCK_UPSTREAM", "FAIL_REQUIRES_REAUDIT"):
        raise ValueError(f"Cannot write final receipt while gate_status={scored['gate_status']!r}")
    payload = dict(scored)
    payload["reviewed_date"] = reviewed_date
    payload.pop("exit_code", None)
    out_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return out_path
