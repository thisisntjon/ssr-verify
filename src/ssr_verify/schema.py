"""Flat errata-row.v1 schema validator, 5 safety firewalls, and Frictionless datapackage.json emitter.

Firewalls enforced deterministically (zero third-party dependencies):
  1. BrowseComp Canary Firewall (blocks canary GUID and verbatim prompt/answer keys)
  2. Public Clock-Date Policy Gate (blocks ISO clock timestamps and HH:MM / am-pm tokens)
  3. PII, Redirect-URL & Dummy-Hash Firewall
  4. SPDX / Open License Firewall (CC-BY-4.0 / CC0 / MIT / Apache-2.0 only)
  5. Flat errata-row.v1 Structural Contract Validator
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

REQUIRED_FIELDS = (
    "erratum_id",
    "audit_id",
    "domain",
    "target_id",
    "target_uri",
    "locator",
    "severity",
    "category",
    "action",
    "summary",
    "evidence",
    "canary_policy",
    "license",
    "verified_date",
)

ALLOWED_DOMAINS = {"metascience", "ai_benchmark", "digital_preservation"}
ALLOWED_SEVERITIES = {"T1_DETERMINISTIC", "T1_CRITICAL", "T2_SUBSTANTIVE", "T2_HAZARD", "T3_MINOR"}
ALLOWED_ACTIONS = {"exclude", "rekey", "patch_harness", "flag_only", "retract_alert"}
ALLOWED_CANARY_POLICIES = {"public_verbatim", "hash_keyed_no_verbatim"}
ALLOWED_LICENSES = {"CC-BY-4.0", "CC0", "MIT", "Apache-2.0"}

# SHA-256 digests of forbidden benchmark canary tokens (stored hashed so no verbatim canary string appears in source).
FORBIDDEN_CANARY_SHA256S = {
    "2c7c9d047919c8e41df91d6f40f34afc8c8d6661d369a0676bcb5edad38b6452",
    "7e08ea556c97cf776a9aabadce9f16ebe26c722447c9235d5a27c45de67c874b",
}
UUID_TOKEN_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.I,
)
CANARY_PREFIX_RE = re.compile(r"\bbrowsecomp:[0-9a-f]{8}\b", re.I)

FORBIDDEN_HASH_KEYED_KEYS = {
    "prompt",
    "problem",
    "question_text",
    "gold_answer",
    "answer_text",
    "verbatim_prompt",
    "question_prompt",
    "plaintext_answer",
}

BROWSECOMP_CATEGORY_WORDS = {
    "contradictory_false_constraint": "the gold answer contradicts one of the prompt constraints",
    "brittle_exact_match_grader": "the exact-match grader rejects valid surface forms of the answer",
    "non_unique_multiple_valid": "more than one answer satisfies every constraint",
    "unverifiable_dead_source": "a required source can no longer be checked",
    "temporal_drift": "the answer has changed since the prompt was written",
}

BROWSECOMP_METADATA_ONLY_SUMMARIES = {
    "contradictory_false_constraint": "A constraint was classified as contradictory or false.",
    "brittle_exact_match_grader": "The answer-matching rule was classified as brittle.",
    "unverifiable_dead_source": "The supporting source could not be verified.",
    "non_unique_multiple_valid": "The constraints were classified as admitting multiple valid answers.",
    "temporal_drift": "The answer was classified as dependent on a changing fact.",
}

BROWSECOMP_WITHHELD_NOTICE = (
    "Benchmark wording, paraphrases, answers, entities and source clues are withheld. "
    "This record carries classification metadata and hashes only."
)

STRICT_CANARY_TEXT_RE = re.compile(r"canary-safe\s+paraphrase:|<HASHED_GOLD>|HASHED_GOLD", re.I)
STRICT_CANARY_CLUE_RE = re.compile(r"\b(?:constraint\s+C\d|fails\s+C\d|C\d-C\d)\b", re.I)
CONFIDENCE_RE = re.compile(r"confidence=([A-Z]+)")


def format_hash_keyed_public_summary(
    row_index: int | None,
    topic: str | None,
    category: str | None,
    severity: str | None,
    confidence: str | None = None,
) -> str:
    """Emit the fixed, entity-free public summary template for BrowseComp hash-keyed errata."""
    what = BROWSECOMP_CATEGORY_WORDS.get(
        str(category or ""),
        str(category or "defect").replace("_", " "),
    )
    where = f"Row {row_index}" if isinstance(row_index, int) and not isinstance(row_index, bool) else "This row"
    topic_text = f" ({topic})" if topic else ""
    conf = f", {str(confidence).lower()} confidence" if confidence else ""
    return (
        f"{where}{topic_text}: {what} ({severity}{conf}). "
        "Prompt wording, entity names and evidence notes are withheld here; "
        "they are in the canary-encrypted evidence file."
    )

FORBIDDEN_URL_TOKENS = (
    "vertexaisearch.cloud.google.com",
    "grounding-api-redirect",
)

DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ISO_CLOCK_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}")
CLOCK_HHMM_RE = re.compile(r"(?<![A-Za-z0-9:_/\-])(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d)?(?![A-Za-z0-9:_/\-])")
AMPM_RE = re.compile(r"\b(?:1[0-2]|0?[1-9])(?::[0-5]\d)?\s*(?:a\.?m\.?|p\.?m\.?)\b", re.I)

HEX32_RE = re.compile(r"^[0-9a-f]{32}$", re.I)
HEX64_RE = re.compile(r"^[0-9a-f]{64}$", re.I)

PII_PATTERNS = [
    ("sharepoint_personal", re.compile(r"sharepoint\.com/personal/(?!<REDACTED>(?:[/\\]|$))", re.I)),
    ("rel_personal", re.compile(r"(?:^|[/\\])personal[/\\]+(?!<REDACTED>(?:[/\\]|$))", re.I)),
    ("win_drive_user", re.compile(r"[A-Za-z]:[/\\]+Users[/\\]+(?!<REDACTED>(?:[/\\]|$))", re.I)),
    ("unc_or_rel_user", re.compile(r"[/\\]+Users[/\\]+(?!<REDACTED>(?:[/\\]|$))", re.I)),
    ("unix_home_user", re.compile(r"/home/(?!<REDACTED>(?:[/\\]|$))", re.I)),
    ("mac_colon_user", re.compile(r":Users:(?!<REDACTED>(?::|$))", re.I)),
    ("outlook_cache", re.compile(r"Content\.Outlook[/\\]+(?!<REDACTED>(?:[/\\]|$))", re.I)),
    ("raw_email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]

# Redaction patterns for safe scrubbing before emitting public shards
_REDACT_SUBS = [
    (re.compile(r"(sharepoint\.com/personal/)([^/\\'\"\[\]\r\n]{1,120})([/\\]|$)", re.I), r"\1<REDACTED>\3"),
    (re.compile(r"((?:^|[/\\])personal[/\\]+)([^/\\'\"\[\]\r\n]{1,120})([/\\]|$)", re.I), r"\1<REDACTED>\3"),
    (re.compile(r"([A-Za-z]:[/\\]+Users[/\\]+)([^/\\'\"\[\]\r\n]{1,80})([/\\]|$)", re.I), r"\1<REDACTED>\3"),
    (re.compile(r"([/\\]+Users[/\\]+)([^/\\'\"\[\]\r\n]{1,80})([/\\]|$)", re.I), r"\1<REDACTED>\3"),
    (re.compile(r"(/home/)([^/\\'\"\[\]\r\n]{1,80})([/\\]|$)", re.I), r"\1<REDACTED>\3"),
    (re.compile(r"(:Users:)([^:'\"\[\]\r\n]{1,80})(:|$)", re.I), r"\1<REDACTED>\3"),
    (re.compile(r"(Content\.Outlook[/\\]+)([^/\\'\"\[\]\r\n]{1,80})([/\\]|$)", re.I), r"\1<REDACTED>\3"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "<REDACTED_EMAIL>"),
]


def redact_pii(text: str | None) -> str:
    if not text:
        return ""
    s = str(text)
    if "/" not in s and "\\" not in s and "@" not in s and ":" not in s:
        return s
    for pat, repl in _REDACT_SUBS:
        s = pat.sub(repl, s)
    return s


def scrub_clock_tokens(text: str | None) -> str:
    """Neutralize ISO clock timestamps and HH:MM / am-pm tokens for public-date-policy compliance."""
    if not text:
        return ""
    s = str(text)
    s = re.sub(r"(\d{4}-\d{2}-\d{2})[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})?", r"\1", s)
    s = AMPM_RE.sub("<time>", s)
    s = CLOCK_HHMM_RE.sub("<time>", s)
    return s


def find_clock_violations(text: str) -> list[str]:
    """Detect ISO clock timestamps or raw HH:MM / am-pm strings that fail public-date-policy."""
    hits: list[str] = []
    for pat in (ISO_CLOCK_RE, CLOCK_HHMM_RE, AMPM_RE):
        for m in pat.finditer(text):
            hits.append(m.group(0))
            if len(hits) >= 5:
                return hits
    return hits


def _iter_strings(obj: Any, path: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((path, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            sub = f"{path}.{k}" if path else str(k)
            out.extend(_iter_strings(v, sub))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.extend(_iter_strings(v, f"{path}[{i}]"))
    return out


def contains_forbidden_canary(text: str) -> bool:
    low = text.lower()
    for tok in UUID_TOKEN_RE.findall(low) + CANARY_PREFIX_RE.findall(low):
        if hashlib.sha256(tok.encode("utf-8")).hexdigest() in FORBIDDEN_CANARY_SHA256S:
            return True
    return False


def _iter_keys(obj: Any, path: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            sub = f"{path}.{k}" if path else str(k)
            out.append((sub, str(k)))
            out.extend(_iter_keys(v, sub))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.extend(_iter_keys(v, f"{path}[{i}]"))
    return out


def validate_errata_row(
    row: dict[str, Any],
    enforce_clock_policy: bool = True,
    strict_canary: bool = False,
) -> list[str]:
    """Validate one errata-row.v1 dict against structure and all 5 safety firewalls.

    Returns a list of error strings (empty list == passed).
    """
    errors: list[str] = []
    if not isinstance(row, dict):
        return ["Row is not a JSON object"]

    for fld in REQUIRED_FIELDS:
        if fld not in row or row[fld] is None or row[fld] == "":
            errors.append(f"Missing required field: {fld}")

    allowed_top = set(REQUIRED_FIELDS) | {"metadata"}
    extra = set(row.keys()) - allowed_top
    if extra:
        errors.append(f"Unexpected top-level fields: {sorted(extra)}")

    if row.get("domain") not in ALLOWED_DOMAINS:
        errors.append(f"Invalid domain: {row.get('domain')!r}")
    if row.get("severity") not in ALLOWED_SEVERITIES:
        errors.append(f"Invalid severity: {row.get('severity')!r}")
    if row.get("action") not in ALLOWED_ACTIONS:
        errors.append(f"Invalid action: {row.get('action')!r}")
    if row.get("canary_policy") not in ALLOWED_CANARY_POLICIES:
        errors.append(f"Invalid canary_policy: {row.get('canary_policy')!r}")
    if row.get("license") not in ALLOWED_LICENSES:
        errors.append(f"License firewall rejected license={row.get('license')!r}; allowed={sorted(ALLOWED_LICENSES)}")

    vdate = str(row.get("verified_date") or "")
    if not DATE_ONLY_RE.match(vdate):
        errors.append(f"verified_date must be YYYY-MM-DD (no clock time), got {vdate!r}")

    ev = row.get("evidence")
    if not isinstance(ev, dict) or not str(ev.get("observed") or "").strip():
        errors.append("evidence must be an object with non-empty 'observed'")
    else:
        md5 = ev.get("source_md5")
        if md5 is not None and md5 != "":
            ms = str(md5).strip().lower()
            if not HEX32_RE.match(ms) or len(set(ms)) == 1:
                errors.append(f"Invalid or dummy source_md5: {md5!r}")
        sha = ev.get("source_sha256")
        if sha is not None and sha != "":
            ss = str(sha).strip().lower()
            if not HEX64_RE.match(ss) or len(set(ss)) == 1:
                errors.append(f"Invalid or dummy source_sha256: {sha!r}")

    # Firewall 1: BrowseComp / Hash-Keyed Canary Gate
    is_hash_keyed = row.get("canary_policy") == "hash_keyed_no_verbatim"
    if is_hash_keyed:
        for kpath, kname in _iter_keys(row):
            if kname.lower() in FORBIDDEN_HASH_KEYED_KEYS:
                errors.append(f"Canary firewall blocked forbidden key {kpath!r} under hash_keyed_no_verbatim")
        if strict_canary:
            exp_val = str(ev.get("expected_or_rule") or "").strip() if isinstance(ev, dict) else ""
            if exp_val and exp_val != BROWSECOMP_WITHHELD_NOTICE:
                errors.append(
                    "Strict canary firewall rejected non-standard evidence.expected_or_rule under hash_keyed_no_verbatim"
                )
            summary_str = str(row.get("summary") or "")
            if STRICT_CANARY_CLUE_RE.search(summary_str):
                errors.append(
                    "Strict canary firewall rejected atomic constraint/clue prose in summary under hash_keyed_no_verbatim"
                )
            if row.get("audit_id") == "browsecomp-audit-2026":
                meta = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
                obs_str = str(ev.get("observed") or "") if isinstance(ev, dict) else ""
                conf_m = CONFIDENCE_RE.search(obs_str)
                cat_key = str(row.get("category") or "").lower()
                allowed_summaries = {
                    format_hash_keyed_public_summary(
                        row_index=meta.get("row_index"),
                        topic=meta.get("topic"),
                        category=cat_key,
                        severity=row.get("severity"),
                        confidence=conf_m.group(1) if conf_m else None,
                    )
                }
                if cat_key in BROWSECOMP_METADATA_ONLY_SUMMARIES:
                    allowed_summaries.add(BROWSECOMP_METADATA_ONLY_SUMMARIES[cat_key])
                if summary_str not in allowed_summaries:
                    errors.append(
                        "Strict canary firewall requires fixed entity-free summary template for browsecomp-audit-2026"
                    )

    for spath, sval in _iter_strings(row):
        low = sval.lower()
        if contains_forbidden_canary(sval):
            errors.append(f"Canary firewall detected forbidden canary token in {spath}")
        if strict_canary and is_hash_keyed and STRICT_CANARY_TEXT_RE.search(sval):
            errors.append(f"Strict canary firewall rejected paraphrase/HASHED_GOLD marker in {spath}")
        for bad_u in FORBIDDEN_URL_TOKENS:
            if bad_u in low:
                errors.append(f"URL firewall blocked grounding redirect in {spath}")
        for pname, ppat in PII_PATTERNS:
            if ppat.search(sval):
                errors.append(f"PII firewall matched {pname} in {spath}")
        if enforce_clock_policy:
            clocks = find_clock_violations(sval)
            if clocks:
                errors.append(f"Clock-date firewall matched {clocks[0]!r} in {spath}")

    return errors


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def build_frictionless_datapackage(
    bundle_dir: Path,
    name: str,
    title: str,
    description: str,
    version: str = "1.0.0",
    data_license: str = "CC-BY-4.0",
    homepage: str = "https://simoneresearch.com/errata/",
    created_date: str = "2026-12-10",
    file_descriptions: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Emit a standard Frictionless Data Package v2 `datapackage.json` for a bundle directory."""
    if not DATE_ONLY_RE.match(created_date):
        raise ValueError(f"created_date must be YYYY-MM-DD, got {created_date!r}")
    desc_map = file_descriptions or {}
    resources: list[dict[str, Any]] = []
    media_map = {
        ".parquet": "application/vnd.apache.parquet",
        ".csv": "text/csv",
        ".json": "application/json",
        ".jsonl": "application/x-ndjson",
        ".md": "text/markdown",
        ".txt": "text/plain",
        ".cff": "text/yaml",
    }

    skip_names = {"datapackage.json", "SHA256SUMS.txt"}
    for fpath in sorted(p for p in bundle_dir.rglob("*") if p.is_file()):
        rel = fpath.relative_to(bundle_dir).as_posix()
        if rel in skip_names or rel.startswith("."):
            continue
        ext = fpath.suffix.lower()
        res_name = re.sub(r"[^a-z0-9._-]+", "-", rel.lower()).strip("-")
        entry: dict[str, Any] = {
            "name": res_name,
            "path": rel,
            "mediatype": media_map.get(ext, "application/octet-stream"),
            "bytes": fpath.stat().st_size,
            "hash": f"sha256:{sha256_file(fpath)}",
        }
        if rel in desc_map:
            entry["description"] = desc_map[rel]
        resources.append(entry)

    lic_url = (
        "https://creativecommons.org/licenses/by/4.0/"
        if data_license == "CC-BY-4.0"
        else "https://opensource.org/licenses/MIT"
    )
    return {
        "profile": "https://datapackage.org/profiles/2.0/datapackage.json",
        "name": name,
        "title": title,
        "version": version,
        "created": created_date,
        "description": description,
        "homepage": homepage,
        "licenses": [{"name": data_license, "path": lic_url}],
        "contributors": [
            {
                "title": "Jonathan Simone",
                "organization": "Simone Systems Research",
                "role": "author",
            }
        ],
        "resources": resources,
    }


def write_sha256sums(bundle_dir: Path) -> Path:
    """Write deterministic SHA256SUMS.txt covering all files in bundle_dir except itself."""
    lines: list[str] = []
    for fpath in sorted(p for p in bundle_dir.rglob("*") if p.is_file()):
        rel = fpath.relative_to(bundle_dir).as_posix()
        if rel == "SHA256SUMS.txt" or rel.startswith("."):
            continue
        lines.append(f"{sha256_file(fpath)}  {rel}")
    out = bundle_dir / "SHA256SUMS.txt"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return out
