"""Reusable Apache Parquet, MLCommons Croissant 1.1, and SHA-256 packager for SSR Pillar 1 audits.

Zero hardcoded machine paths, zero private data store coupling, MIT-licensed.
Conforms to SSR Wave 1 `errata-row.v1` ingestion and public-safety firewalls:
- strict YYYY-MM-DD dates (zero clock times)
- zero local Windows/macOS user paths
- canary-safe `hash_keyed_no_verbatim` enforcement
- byte-for-byte SHA-256 parity across files, `croissant.json`, and `SHA256SUMS.txt`
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

import pandas as pd

DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
CLOCK_TOKEN_RE = re.compile(
    r"(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}|\b\d{1,2}:\d{2}\s*(?:am|pm)\b|\b(?:[01]\d|2[0-3]):[0-5]\d\b)",
    re.IGNORECASE,
)
LOCAL_PATH_RE = re.compile(r"(?:[A-Za-z]:\\|/Users/|/home/[a-zA-Z0-9_.-]+/|/personal/)")
FORBIDDEN_CANARY_KEYS = frozenset(
    {
        "prompt",
        "problem",
        "question_text",
        "question_prompt",
        "gold_answer",
        "answer_text",
        "verbatim_prompt",
        "plaintext_answer",
    }
)
ALLOWED_LICENSES = {
    "CC-BY-4.0": "https://creativecommons.org/licenses/by/4.0/",
    "CC0": "https://creativecommons.org/publicdomain/zero/1.0/",
    "MIT": "https://opensource.org/licenses/MIT",
    "Apache-2.0": "https://www.apache.org/licenses/LICENSE-2.0",
}


@dataclass(frozen=True)
class AuditMetadata:
    """Metadata describing a public SSR Pillar 1 audit dataset."""

    slug: str
    name: str
    description: str
    published_date: str
    version: str = "1.0.0"
    license_id: str = "CC-BY-4.0"
    base_url: str = ""
    creator_name: str = "Jonathan Simone"
    creator_url: str = "https://simoneresearch.com/about/"
    derived_from: str = ""
    recordset_id: str = "errata_rows"
    recordset_description: str = "Verified empirical errata rows."

    def resolved_base_url(self) -> str:
        raw = self.base_url or f"https://simoneresearch.com/errata/{self.slug}/"
        return raw if raw.endswith("/") else raw + "/"

    def validate(self) -> None:
        if not re.match(r"^[a-z0-9][a-z0-9-]{1,79}$", self.slug):
            raise ValueError(f"Invalid kebab-case slug: {self.slug!r}")
        if not DATE_ONLY_RE.match(self.published_date):
            raise ValueError(
                f"published_date must be strict YYYY-MM-DD (got {self.published_date!r})"
            )
        if self.license_id not in ALLOWED_LICENSES:
            raise ValueError(
                f"Unsupported license_id {self.license_id!r}; expected one of {sorted(ALLOWED_LICENSES)}"
            )
        for field_name, val in (
            ("name", self.name),
            ("description", self.description),
            ("base_url", self.resolved_base_url()),
            ("derived_from", self.derived_from),
            ("recordset_description", self.recordset_description),
        ):
            if "\u2014" in val:
                raise ValueError(f"Em dash disallowed in public copy field {field_name!r}")
            if LOCAL_PATH_RE.search(val):
                raise ValueError(f"Local machine path disallowed in {field_name!r}: {val!r}")
            if CLOCK_TOKEN_RE.search(val):
                raise ValueError(f"Clock timestamp disallowed in {field_name!r}: {val!r}")


@dataclass(frozen=True)
class FileSpec:
    """File included in a Croissant 1.1 distribution."""

    path: Path
    encoding_format: str
    description: str
    extra_id: str = ""

    @property
    def file_id(self) -> str:
        return self.extra_id or self.path.name


def sha256_file(path: Path) -> str:
    """Return lowercase hex SHA-256 digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _clean_copy(text: str) -> str:
    """Normalize whitespace and replace em/en dashes for public-safe copy."""
    return re.sub(r"\s+", " ", str(text).replace("\u2014", " - ").replace("\u2013", "-")).strip()


def _infer_croissant_dtype(series: pd.Series) -> str:
    dtype = series.dtype
    if pd.api.types.is_bool_dtype(dtype):
        return "sc:Boolean"
    if pd.api.types.is_integer_dtype(dtype):
        return "sc:Integer"
    if pd.api.types.is_float_dtype(dtype):
        return "sc:Float"
    return "sc:Text"


def build_croissant_1_1(
    meta: AuditMetadata,
    files: Sequence[FileSpec],
    parquet_file_id: str,
    df: pd.DataFrame,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Construct a valid MLCommons Croissant 1.1 JSON-LD dict and checksum table."""
    meta.validate()
    base_url = meta.resolved_base_url()

    dist_objects: list[dict[str, Any]] = []
    checksums: dict[str, dict[str, Any]] = {}

    for spec in files:
        if not spec.path.is_file():
            raise FileNotFoundError(f"Missing distribution file: {spec.path}")
        if LOCAL_PATH_RE.search(spec.description) or CLOCK_TOKEN_RE.search(spec.description):
            raise ValueError(f"Unsafe text in file description for {spec.path.name}")
        digest = sha256_file(spec.path)
        size = spec.path.stat().st_size
        checksums[spec.path.name] = {"sha256": digest, "bytes": size}
        dist_objects.append(
            {
                "@type": "cr:FileObject",
                "@id": spec.file_id,
                "name": spec.path.name,
                "description": _clean_copy(spec.description),
                "contentUrl": f"{base_url}{spec.path.name}",
                "encodingFormat": spec.encoding_format,
                "sha256": digest,
                "contentSize": f"{size} B",
            }
        )

    fields_meta = [
        {
            "@type": "cr:Field",
            "@id": f"{meta.recordset_id}/{col}",
            "name": str(col),
            "dataType": _infer_croissant_dtype(df[col]),
            "source": {
                "fileObject": {"@id": parquet_file_id},
                "extract": {"column": str(col)},
            },
        }
        for col in df.columns
    ]

    croissant: dict[str, Any] = {
        "@context": {
            "@language": "en",
            "@vocab": "https://schema.org/",
            "cr": "http://mlcommons.org/croissant/",
            "dct": "http://purl.org/dc/terms/",
            "sc": "https://schema.org/",
            "prov": "http://www.w3.org/ns/prov#",
            "conformsTo": "dct:conformsTo",
            "data": {"@id": "cr:data", "@type": "@json"},
            "field": "cr:field",
            "fileObject": "cr:fileObject",
            "recordSet": "cr:recordSet",
            "source": "cr:source",
            "extract": "cr:extract",
            "column": "cr:column",
            "dataType": {"@id": "cr:dataType", "@type": "@vocab"},
        },
        "@type": "sc:Dataset",
        "conformsTo": "http://mlcommons.org/croissant/1.1",
        "name": meta.name,
        "description": _clean_copy(meta.description),
        "license": ALLOWED_LICENSES[meta.license_id],
        "version": meta.version,
        "datePublished": meta.published_date,
        "creator": {
            "@type": "Person",
            "name": meta.creator_name,
            "url": meta.creator_url,
        },
        "url": base_url,
        "distribution": dist_objects,
        "recordSet": [
            {
                "@type": "cr:RecordSet",
                "@id": meta.recordset_id,
                "name": meta.recordset_id,
                "description": _clean_copy(meta.recordset_description),
                "field": fields_meta,
            }
        ],
    }
    if meta.derived_from:
        croissant["prov:wasDerivedFrom"] = meta.derived_from

    return croissant, checksums


def _write_lf_text(path: Path, content: str) -> None:
    path.write_bytes(content.replace("\r\n", "\n").encode("utf-8"))


def package_table_to_croissant(
    rows: Sequence[Mapping[str, Any]],
    out_dir: Path,
    parquet_filename: str,
    meta: AuditMetadata,
    extra_files: Sequence[FileSpec] = (),
    parquet_description: str = "Flat Apache Parquet table of audited errata records.",
) -> dict[str, Any]:
    """Write rows to Apache Parquet, emit Croissant 1.1 metadata, and write SHA256SUMS."""
    if not rows:
        raise ValueError("Cannot package an empty row sequence")
    meta.validate()
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    df = pd.DataFrame(list(rows))
    parquet_path = out_dir / parquet_filename
    df.to_parquet(parquet_path, index=False)

    all_specs = [
        FileSpec(
            path=parquet_path,
            encoding_format="application/vnd.apache.parquet",
            description=parquet_description,
        ),
        *extra_files,
    ]
    croissant, checksums = build_croissant_1_1(
        meta=meta,
        files=all_specs,
        parquet_file_id=parquet_path.name,
        df=df,
    )

    croissant_path = out_dir / "croissant.json"
    _write_lf_text(croissant_path, json.dumps(croissant, indent=2, ensure_ascii=False) + "\n")
    checksums[croissant_path.name] = {
        "sha256": sha256_file(croissant_path),
        "bytes": croissant_path.stat().st_size,
    }

    sums_txt = out_dir / "SHA256SUMS.txt"
    _write_lf_text(
        sums_txt,
        "\n".join(f"{info['sha256']}  {name}" for name, info in sorted(checksums.items())) + "\n",
    )
    sums_json = out_dir / "SHA256SUMS.json"
    _write_lf_text(sums_json, json.dumps(checksums, indent=2, sort_keys=True) + "\n")

    verify_bundle_integrity(out_dir)
    return {
        "out_dir": str(out_dir),
        "row_count": len(df),
        "parquet": parquet_path.name,
        "croissant": croissant_path.name,
        "files": checksums,
    }


def _flatten_errata_v1_row(row: Mapping[str, Any]) -> dict[str, Any]:
    """Flatten one `errata-row.v1` JSON object into Parquet-friendly columns with safety checks."""
    required = (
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
    missing = [k for k in required if k not in row]
    if missing:
        raise ValueError(f"errata-row.v1 missing required fields: {missing}")

    if not DATE_ONLY_RE.match(str(row["verified_date"])):
        raise ValueError(f"verified_date must be YYYY-MM-DD (got {row['verified_date']!r})")
    if row["license"] not in ALLOWED_LICENSES:
        raise ValueError(f"Disallowed row license: {row['license']!r}")

    canary_policy = str(row["canary_policy"])
    if canary_policy not in ("public_verbatim", "hash_keyed_no_verbatim"):
        raise ValueError(f"Invalid canary_policy: {canary_policy!r}")

    if canary_policy == "hash_keyed_no_verbatim":
        def _scan_forbidden(obj: Any) -> None:
            if isinstance(obj, Mapping):
                for k, v in obj.items():
                    if str(k).lower() in FORBIDDEN_CANARY_KEYS:
                        raise ValueError(
                            f"Canary firewall: key {k!r} forbidden under hash_keyed_no_verbatim"
                        )
                    _scan_forbidden(v)
            elif isinstance(obj, list):
                for item in obj:
                    _scan_forbidden(item)

        _scan_forbidden(row)

    ev = row["evidence"]
    if not isinstance(ev, Mapping) or not ev.get("observed"):
        raise ValueError(f"Row {row['erratum_id']} missing evidence.observed")

    metadata_obj = row.get("metadata") or {}
    flat = {
        "erratum_id": str(row["erratum_id"]),
        "audit_id": str(row["audit_id"]),
        "domain": str(row["domain"]),
        "target_id": str(row["target_id"]),
        "target_uri": str(row["target_uri"]),
        "locator": str(row["locator"]),
        "severity": str(row["severity"]),
        "category": str(row["category"]),
        "action": str(row["action"]),
        "summary": _clean_copy(str(row["summary"])),
        "evidence_observed": _clean_copy(str(ev["observed"])),
        "evidence_expected_or_rule": _clean_copy(str(ev.get("expected_or_rule", ""))),
        "evidence_source_md5": str(ev.get("source_md5", "")),
        "evidence_source_sha256": str(ev.get("source_sha256", "")),
        "evidence_verifier_cmd": str(ev.get("verifier_cmd", "")),
        "evidence_primary_urls": "; ".join(str(u) for u in (ev.get("primary_urls") or [])),
        "canary_policy": canary_policy,
        "license": str(row["license"]),
        "verified_date": str(row["verified_date"]),
        "metadata_json": json.dumps(metadata_obj, ensure_ascii=False, sort_keys=True),
    }

    for k, v in flat.items():
        if LOCAL_PATH_RE.search(v):
            raise ValueError(f"Local machine path detected in {row['erratum_id']}.{k}: {v!r}")
    return flat


def package_errata_v1_bundle(
    rows_jsonl: Path,
    out_dir: Path,
    meta: AuditMetadata,
    summary_json: Path | None = None,
    overlay_jsonl: Path | None = None,
) -> dict[str, Any]:
    """Package any Pillar 1 `errata-row.v1` JSONL release into Parquet + Croissant 1.1 + SHA256SUMS."""
    rows_jsonl = Path(rows_jsonl)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    raw_rows = [
        json.loads(line)
        for line in rows_jsonl.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    flat_rows = [_flatten_errata_v1_row(r) for r in raw_rows]

    out_jsonl = out_dir / "errata_rows.jsonl"
    _write_lf_text(
        out_jsonl,
        "\n".join(json.dumps(r, ensure_ascii=False) for r in raw_rows) + "\n",
    )

    extras: list[FileSpec] = [
        FileSpec(
            path=out_jsonl,
            encoding_format="application/x-ndjson",
            description="Canonical errata-row.v1 newline-delimited JSON evidence rows.",
        )
    ]

    if summary_json is not None:
        summary_text = Path(summary_json).read_text(encoding="utf-8")
        if LOCAL_PATH_RE.search(summary_text) or CLOCK_TOKEN_RE.search(summary_text):
            raise ValueError("summary.json failed public dates-only or zero-local-path firewall")
        out_summary = out_dir / "summary.json"
        _write_lf_text(out_summary, summary_text)
        extras.append(
            FileSpec(
                path=out_summary,
                encoding_format="application/json",
                description="Aggregate audit statistics, confidence intervals, and verification summary.",
            )
        )

    if overlay_jsonl is not None:
        overlay_text = Path(overlay_jsonl).read_text(encoding="utf-8")
        if LOCAL_PATH_RE.search(overlay_text):
            raise ValueError("overlay JSONL failed zero-local-path firewall")
        out_overlay = out_dir / Path(overlay_jsonl).name
        _write_lf_text(out_overlay, overlay_text)
        extras.append(
            FileSpec(
                path=out_overlay,
                encoding_format="application/x-ndjson",
                description="Non-destructive evaluation overlay (exclude / rekey / patch_harness actions).",
            )
        )

    parquet_name = f"{meta.slug.replace('-', '_')}_errata.parquet"
    return package_table_to_croissant(
        rows=flat_rows,
        out_dir=out_dir,
        parquet_filename=parquet_name,
        meta=meta,
        extra_files=extras,
        parquet_description=f"Flat Apache Parquet table of {len(flat_rows)} verified errata-row.v1 records.",
    )


def verify_bundle_integrity(bundle_dir: Path) -> dict[str, str]:
    """Verify SHA256SUMS.txt, croissant.json digests, date-only policy, and zero local paths."""
    bundle_dir = Path(bundle_dir)
    sums_path = bundle_dir / "SHA256SUMS.txt"
    croissant_path = bundle_dir / "croissant.json"
    if not sums_path.is_file() or not croissant_path.is_file():
        raise FileNotFoundError("Bundle missing SHA256SUMS.txt or croissant.json")

    sums_text = sums_path.read_text(encoding="utf-8")
    if LOCAL_PATH_RE.search(sums_text) or CLOCK_TOKEN_RE.search(sums_text):
        raise ValueError("SHA256SUMS.txt failed public-safety firewall")

    verified: dict[str, str] = {}
    for line in sums_text.splitlines():
        if not line.strip():
            continue
        m = re.match(r"^([0-9a-f]{64})  (.+)$", line)
        if not m:
            raise ValueError(f"Malformed SHA256SUMS line: {line!r}")
        expected_hash, name = m.group(1), m.group(2)
        target = bundle_dir / name
        if not target.is_file():
            raise FileNotFoundError(f"SHA256SUMS references missing file: {name}")
        actual = sha256_file(target)
        if actual != expected_hash:
            raise ValueError(f"SHA-256 mismatch for {name}: {actual} != {expected_hash}")
        verified[name] = actual

    croissant_text = croissant_path.read_text(encoding="utf-8")
    if LOCAL_PATH_RE.search(croissant_text) or CLOCK_TOKEN_RE.search(croissant_text):
        raise ValueError("croissant.json failed public-safety firewall")
    croissant = json.loads(croissant_text)
    if croissant.get("conformsTo") != "http://mlcommons.org/croissant/1.1":
        raise ValueError(f"Unexpected conformsTo: {croissant.get('conformsTo')!r}")
    if not DATE_ONLY_RE.match(str(croissant.get("datePublished", ""))):
        raise ValueError("croissant.json datePublished must be YYYY-MM-DD")

    for dist in croissant.get("distribution", []):
        name = dist["name"]
        if name not in verified:
            raise ValueError(f"Croissant distribution file missing from SHA256SUMS.txt: {name}")
        if dist["sha256"] != verified[name]:
            raise ValueError(f"Croissant sha256 mismatch for {name}")

    return verified
