"""Read-only OOXML spreadsheet forensic scanner (zero external dependencies).

Never executes Excel formulas, VBA macros, or external links. Parses raw OOXML XML
directly via stdlib zipfile + xml.etree.ElementTree (~20ms per typical workbook).
Supports JSON and SARIF 2.1.0 output for CI and editorial intake gates.
"""

from __future__ import annotations

import concurrent.futures
import errno
import hashlib
import io
import json
import posixpath
import re
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from ssr_verify import __version__
from ssr_verify.schema import redact_pii

NS_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
NS_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
NS_PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"

TAG_C = f"{{{NS_MAIN}}}c"
TAG_F = f"{{{NS_MAIN}}}f"
TAG_V = f"{{{NS_MAIN}}}v"
TAG_IS = f"{{{NS_MAIN}}}is"
TAG_T = f"{{{NS_MAIN}}}t"

BUILTIN_DATE_NUMFMTS = {14, 15, 16, 17, 18, 19, 20, 21, 22, 45, 46, 47}
STRICT_LITERAL_ERRORS = {"#REF!", "#DIV/0!", "#VALUE!", "#NAME?", "#NUM!", "#SPILL!", "#NULL!", "#CALC!"}

COL_REF_RE = re.compile(r"^(\$?)([A-Z]+)(\$?)(\d+)$")
CELL_TOKEN_RE = re.compile(r"(\$?[A-Z]{1,3}\$?\d+)")
EXT_FORMULA_REF_RE = re.compile(r"\[\d+\]")

ID_HEADER_RE = re.compile(
    r"(?:^|[^a-z0-9])(id|ids|accession|acc|barcode|sample|taxid|taxon|ensembl|ncbi|gene_id|probe|rsid|snp|"
    r"identifier|record|patient|subject|catalog|serial|sku|lot|code|umi|geo|gsm|gse|srr|err|pmid|pmcid)(?:$|[^a-z0-9])",
    re.I,
)
GENE_HEADER_RE = re.compile(r"(?:^|[^a-z0-9])(gene|symbol|hgnc|locus|orf|mgi|entrez)(?:$|[^a-z0-9])", re.I)
GENE_DATE_TEXT_RE = re.compile(r"^(\d{1,2}-(Mar|Sep|Oct|Dec)|(Mar|Sep|Oct|Dec)-\d{1,2})$", re.I)

RE_INF_MANGLE = re.compile(r"^[+-]\s*inf(?:inity)?$", re.I)
RE_DNA_SEQ_MANGLE = re.compile(r"^[+-]\s*[ACGTUN]{6,}$", re.I)
RE_HEADER_LOG_MANGLE = re.compile(
    r"^-\s*log(?:10|2)?\s*(?:\(\s*(?:p[-_]?val(?:ue)?|padj|fdr|q[-_]?val(?:ue)?|p)\s*\)|[_ ]?(?:p[-_]?val(?:ue)?|padj|fdr|q[-_]?val(?:ue)?|p))$",
    re.I,
)
RE_EXPLICIT_NA_SENTINEL = re.compile(r"^=?\s*NA\s*\(\s*\)$", re.I)
RE_IF_NA_SENTINEL = re.compile(r"\bNA\s*\(\s*\)", re.I)

_COL_IDX_CACHE: dict[str, int] = {}


def _col_to_idx(col: str) -> int:
    c = _COL_IDX_CACHE.get(col)
    if c is not None:
        return c
    idx = 0
    for ch in col:
        idx = idx * 26 + (ord(ch) - 64)
    _COL_IDX_CACHE[col] = idx
    return idx


def _idx_to_col(idx: int) -> str:
    out: list[str] = []
    while idx > 0:
        idx, rem = divmod(idx - 1, 26)
        out.append(chr(65 + rem))
    return "".join(reversed(out))


def _split_ref(ref: str):
    m = COL_REF_RE.match(ref)
    if not m:
        return None
    return m.group(1), _col_to_idx(m.group(2)), m.group(3), int(m.group(4))


def _parse_cell_range(ref_expr: str | None) -> list[tuple[int, int, int, int]]:
    """Parse an OOXML A1 cell or rectangular range into normalized (r1, c1, r2, c2) tuples."""
    if not ref_expr:
        return []
    ranges: list[tuple[int, int, int, int]] = []
    for token in ref_expr.strip().split():
        parts = token.split(":")
        if len(parts) == 1:
            p1 = _split_ref(parts[0].upper())
            if not p1:
                continue
            r1, c1 = p1[3], p1[1]
            if r1 >= 1 and c1 >= 1:
                ranges.append((r1, c1, r1, c1))
        elif len(parts) == 2:
            p1 = _split_ref(parts[0].upper())
            p2 = _split_ref(parts[1].upper())
            if not p1 or not p2:
                continue
            r1, c1 = p1[3], p1[1]
            r2, c2 = p2[3], p2[1]
            if r1 >= 1 and c1 >= 1 and r2 >= 1 and c2 >= 1:
                ranges.append((min(r1, r2), min(c1, c2), max(r1, r2), max(c1, c2)))
    return ranges


class _RangeFormulaIndex:
    """Fast per-worksheet index of (r1, c1, r2, c2) formula ranges for array/shared formulas."""

    __slots__ = ("_by_col", "_active_multi", "_all", "_last_row", "_monotonic")

    def __init__(self) -> None:
        self._by_col: dict[int, list[tuple[int, int, tuple[str, str]]]] = {}
        self._active_multi: list[tuple[int, int, int, int, tuple[str, str]]] = []
        self._all: list[tuple[int, int, int, int, tuple[str, str]]] = []
        self._last_row = 0
        self._monotonic = True

    def __bool__(self) -> bool:
        return bool(self._all)

    def add(self, r1: int, c1: int, r2: int, c2: int, anchor_ref: str, formula: str) -> None:
        payload = (anchor_ref, formula)
        entry = (r1, c1, r2, c2, payload)
        self._all.append(entry)
        if c1 == c2:
            col_list = self._by_col.get(c1)
            if col_list is None:
                self._by_col[c1] = [(r1, r2, payload)]
            else:
                col_list.append((r1, r2, payload))
        else:
            self._active_multi.append(entry)

    def advance_row(self, r_idx: int) -> None:
        if r_idx < self._last_row:
            self._monotonic = False
            return
        if r_idx > self._last_row:
            self._last_row = r_idx
            if self._active_multi:
                self._active_multi = [rng for rng in self._active_multi if rng[2] >= r_idx]

    def find(self, r_idx: int, c_idx: int) -> tuple[str, str] | None:
        col_list = self._by_col.get(c_idx)
        if col_list:
            if self._monotonic and len(col_list) > 8:
                col_list = [item for item in col_list if item[1] >= r_idx]
                self._by_col[c_idx] = col_list
            for r1, r2, payload in reversed(col_list):
                if r1 <= r_idx <= r2:
                    return payload
        multi = self._active_multi if self._monotonic else self._all
        for r1, c1, r2, c2, payload in multi:
            if r1 <= r_idx <= r2 and c1 <= c_idx <= c2:
                return payload
        return None

    def find_any(self, r_idx: int, c_idx: int) -> tuple[str, str] | None:
        """Full lookup independent of XML cell order (used on pending_errors post-pass)."""
        for r1, c1, r2, c2, payload in self._all:
            if r1 <= r_idx <= r2 and c1 <= c_idx <= c2:
                return payload
        return None


def _shift_formula(anchor_formula: str, anchor_ref: str, target_ref: str) -> str:
    a = _split_ref(anchor_ref)
    t = _split_ref(target_ref)
    if not a or not t or not anchor_formula:
        return anchor_formula
    dcol = t[1] - a[1]
    drow = t[3] - a[3]
    if dcol == 0 and drow == 0:
        return anchor_formula
    parts = anchor_formula.split('"')
    for i in range(0, len(parts), 2):
        def _repl(m):
            tok = m.group(1)
            sp = _split_ref(tok)
            if not sp:
                return tok
            c_abs, c_idx, r_abs, r_idx = sp
            nc = c_idx if c_abs else c_idx + dcol
            nr = r_idx if r_abs else r_idx + drow
            if nc < 1 or nr < 1:
                return tok
            return f"{c_abs}{_idx_to_col(nc)}{r_abs}{nr}"
        parts[i] = CELL_TOKEN_RE.sub(_repl, parts[i])
    return '"'.join(parts)


def _is_date_numfmt_code(fmt: str) -> bool:
    if not fmt:
        return False
    cleaned = re.sub(r'"[^"]*"', "", fmt)
    cleaned = re.sub(r"\[[^\]]*\]", "", cleaned)
    cleaned = re.sub(r"\\.", "", cleaned)
    low = cleaned.lower()
    return any(tok in low for tok in ("yy", "dd", "mmm", "d/", "/d", "-d", "d-"))


def _classify_external_link(raw_target: str) -> str:
    low = raw_target.lower()
    if "sharepoint.com" in low or "onedrive" in low or "/personal/" in low:
        return "sharepoint_onedrive"
    if "content.outlook" in low or "inetcache" in low:
        return "outlook_temp_cache"
    if "dropbox" in low:
        return "dropbox_cloud"
    if "/volumes/" in low:
        return "external_volume"
    if "baidu" in low or "icloud" in low or "google drive" in low:
        return "personal_cloud_sync"
    if re.search(r"^[a-z]:[/\\]|file:///[a-z]:|\\\\users\\", low):
        return "local_windows"
    if "/users/" in low or "/home/" in low or ":users:" in low:
        return "local_macos_unix"
    if low.startswith("http://") or low.startswith("https://"):
        return "remote_http"
    return "relative_or_other"


def _sanitize_external_link(raw_target: str, subtype: str) -> str:
    sha12 = hashlib.sha256(raw_target.encode("utf-8", errors="ignore")).hexdigest()[:12]
    clean = raw_target.split("?", 1)[0].split("#", 1)[0]
    segs = [seg for seg in re.split(r"[/\\]+", clean) if seg]
    base = segs[-1] if segs else ""
    ext = "none"
    if "." in base:
        cand = "." + base.rsplit(".", 1)[1].lower()
        if 2 <= len(cand) <= 8 and cand[1:].isalnum():
            ext = cand
    return f"{subtype} | ext={ext} | depth={len(segs)} | sha256={sha12}"


def classify_error_cell(
    err_code: str,
    has_formula: bool,
    formula: str | None,
    src_kind: str,
    col_num_count: int,
    row_nonempty: int,
) -> tuple[str, str, str | None]:
    f_clean = (formula or "").strip()
    if f_clean.startswith("="):
        f_clean = f_clean[1:].strip()

    if has_formula:
        if err_code == "#REF!":
            return "TIER1", "A1_BROKEN_REF", None
        if err_code == "#VALUE!":
            return "TIER1", "A2_BROKEN_VALUE", None
        if err_code == "#N/A":
            if RE_EXPLICIT_NA_SENTINEL.match(f_clean):
                return "EXCLUDED_BENIGN", "BENIGN_NA_SENTINEL", "explicit_NA_sentinel"
            if RE_IF_NA_SENTINEL.search(f_clean) and not re.search(r"\b(VLOOKUP|HLOOKUP|XLOOKUP|LOOKUP|MATCH|INDEX)\b", f_clean, re.I):
                return "EXCLUDED_BENIGN", "BENIGN_IF_NA_SENTINEL", "conditional_NA_sentinel"
            return "TIER1", "A3_BROKEN_LOOKUP_NA", None
        if err_code == "#DIV/0!":
            if col_num_count >= 3 and row_nonempty >= 2:
                return "TIER1", "A4_BROKEN_DIV0", None
            return "EXCLUDED_BENIGN", "BENIGN_EMPTY_DIV0", "empty_row_div0"
        if err_code in ("#NUM!", "#SPILL!", "#CALC!", "#NULL!"):
            return "TIER1", "A5_BROKEN_NUM_SPILL_NULL", None
        if err_code == "#NAME?":
            if RE_INF_MANGLE.match(f_clean):
                return "TIER1", "B1_R_INF_MANGLE", None
            if RE_DNA_SEQ_MANGLE.match(f_clean):
                return "TIER1", "B2_SEQ_PRIMER_MANGLE", None
            if RE_HEADER_LOG_MANGLE.match(f_clean):
                return "TIER1", "B3_HEADER_EXPR_MANGLE", None
            if (
                (f_clean.startswith("-") or f_clean.startswith("+"))
                and not re.match(r"^[+-]\s*[A-Z]{1,3}\d+", f_clean)
                and not re.search(r"\b[A-Z]{1,3}\d+:[A-Z]{1,3}\d+\b", f_clean)
            ):
                return "TIER1", "B4_TERM_HYPHEN_MANGLE", None
            return "TIER1", "A6_FORMULA_TYPO_NAME", None
        return "EXCLUDED_BENIGN", "BENIGN_OTHER_FORMULA_ERR", f"other_{err_code}"

    if src_kind == "literal_str":
        if err_code == "#REF!":
            return "TIER1", "C1_PASTED_REF", None
        if err_code == "#VALUE!":
            return "TIER1", "C2_PASTED_VALUE", None
        if err_code == "#NUM!":
            return "TIER1", "C3_PASTED_NUM", None
        if err_code == "#NAME?":
            return "TIER1", "C4_PASTED_NAME", None
        if err_code == "#DIV/0!":
            if col_num_count >= 3 and row_nonempty >= 2:
                return "TIER1", "C5_PASTED_DIV0", None
            return "EXCLUDED_BENIGN", "BENIGN_EMPTY_DIV0", "literal_empty_row_div0"
        return "EXCLUDED_BENIGN", "BENIGN_LITERAL_OTHER", "literal_other"

    if err_code == "#NULL!":
        return "EXCLUDED_BENIGN", "BENIGN_SPSS_NULL", "spss_static_NULL"
    if err_code == "#N/A":
        return "EXCLUDED_BENIGN", "BENIGN_STATIC_NA", "static_NA_no_formula"
    if err_code == "#REF!":
        return "TIER1", "C1_PASTED_REF", None
    if err_code == "#VALUE!":
        return "TIER1", "C2_PASTED_VALUE", None
    if err_code == "#NUM!":
        return "TIER1", "C3_PASTED_NUM", None
    if err_code == "#NAME?":
        return "TIER1", "C4_PASTED_NAME", None
    if err_code == "#DIV/0!":
        if col_num_count >= 3 and row_nonempty >= 2:
            return "TIER1", "C5_PASTED_DIV0", None
        return "EXCLUDED_BENIGN", "BENIGN_EMPTY_DIV0", "static_empty_row_div0"
    return "EXCLUDED_BENIGN", "BENIGN_STATIC_OTHER", f"static_other_{err_code}"


def scan_xlsx_bytes(
    raw_bytes: bytes,
    source_name: str = "<memory>.xlsx",
    max_sheet_xml_bytes: int = 35 * 1024 * 1024,
    max_shared_strings_bytes: int = 80 * 1024 * 1024,
    max_findings_per_sheet: int = 25,
) -> dict[str, Any]:
    """Scan raw .xlsx/.xlsm bytes read-only with ZIP-bomb size guards."""
    md5_hex = hashlib.md5(raw_bytes).hexdigest()
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()

    result: dict[str, Any] = {
        "file": source_name,
        "bytes": len(raw_bytes),
        "md5": md5_hex,
        "sha256": sha256_hex,
        "zip_ok": False,
        "parse_error": None,
        "sheet_count": 0,
        "skipped_oversize_sheets": 0,
        "total_cells": 0,
        "formula_cells": 0,
        "tier1_error_cells": 0,
        "tier1_categories": {},
        "excluded_benign": {},
        "has_vba_macros": False,
        "date1904": False,
        "external_link_count": 0,
        "hidden_sheet_tier1_errors": 0,
        "id_trunc_cells": 0,
        "gene_date_control_cells": 0,
        "findings": [],
        "hazards": [],
    }

    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes))
    except Exception as exc:
        result["parse_error"] = f"bad_zip:{type(exc).__name__}"
        result["hazards"].append({
            "hazard_type": "D2_CORRUPT_ZIP",
            "subtype": type(exc).__name__,
            "detail": result["parse_error"],
        })
        return result

    with zf:
        names = set(zf.namelist())
        result["zip_ok"] = True
        result["has_vba_macros"] = any(n.lower().endswith("vbaproject.bin") for n in names)
        if result["has_vba_macros"]:
            result["hazards"].append({
                "hazard_type": "D6_VBA_MACROS",
                "subtype": "vba_macro",
                "detail": "Contains xl/vbaProject.bin (not executed)",
            })

        # 1. styles.xml
        date_xf_indices: set[int] = set()
        if "xl/styles.xml" in names:
            try:
                if zf.getinfo("xl/styles.xml").file_size <= max_sheet_xml_bytes:
                    sroot = ET.fromstring(zf.read("xl/styles.xml"))
                    custom_date_ids: set[int] = set()
                    numfmts = sroot.find(f"{{{NS_MAIN}}}numFmts")
                    if numfmts is not None:
                        for nf in numfmts.findall(f"{{{NS_MAIN}}}numFmt"):
                            nfid = int(nf.attrib.get("numFmtId", -1))
                            if _is_date_numfmt_code(nf.attrib.get("formatCode", "")):
                                custom_date_ids.add(nfid)
                    cellxfs = sroot.find(f"{{{NS_MAIN}}}cellXfs")
                    if cellxfs is not None:
                        for idx_xf, xf in enumerate(cellxfs.findall(f"{{{NS_MAIN}}}xf")):
                            nfid = int(xf.attrib.get("numFmtId", -1))
                            if nfid in BUILTIN_DATE_NUMFMTS or nfid in custom_date_ids:
                                date_xf_indices.add(idx_xf)
            except Exception:
                pass

        # 2. externalLinks (zero-PII structural fingerprint)
        seen_ext: set[str] = set()
        for n in sorted(names):
            if n.startswith("xl/externalLinks/_rels/") and n.endswith(".rels"):
                try:
                    rroot = ET.fromstring(zf.read(n))
                    for rel in rroot.findall(f"{{{NS_PKG_REL}}}Relationship"):
                        raw_tgt = urllib.parse.unquote(rel.attrib.get("Target", ""))
                        if not raw_tgt:
                            continue
                        subtype = _classify_external_link(raw_tgt)
                        detail = _sanitize_external_link(raw_tgt, subtype)
                        if detail in seen_ext:
                            continue
                        seen_ext.add(detail)
                        result["external_link_count"] += 1
                        result["hazards"].append({
                            "hazard_type": "D1_EXTERNAL_LINK",
                            "subtype": subtype,
                            "detail": detail,
                        })
                except Exception:
                    pass

        # 3. sharedStrings.xml (ZIP-bomb guarded)
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            try:
                if zf.getinfo("xl/sharedStrings.xml").file_size <= max_shared_strings_bytes:
                    ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
                    for si in ss_root.findall(f"{{{NS_MAIN}}}si"):
                        shared_strings.append("".join(t.text or "" for t in si.iter(TAG_T)))
            except Exception:
                pass

        # 4. workbook.xml & rels
        sheets: list[tuple[str, str, str]] = []
        if "xl/workbook.xml" in names:
            try:
                wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
                wbpr = wb_root.find(f"{{{NS_MAIN}}}workbookPr")
                if wbpr is not None and wbpr.attrib.get("date1904") in ("1", "true", "True"):
                    result["date1904"] = True
                rel_map: dict[str, str] = {}
                if "xl/_rels/workbook.xml.rels" in names:
                    rroot = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
                    for rel in rroot.findall(f"{{{NS_PKG_REL}}}Relationship"):
                        raw_t = rel.attrib.get("Target", "")
                        if not raw_t:
                            continue
                        tgt = (
                            posixpath.normpath(raw_t.lstrip("/"))
                            if raw_t.startswith("/")
                            else posixpath.normpath(posixpath.join("xl", raw_t))
                        )
                        rel_map[rel.attrib.get("Id", "")] = tgt
                sh_parent = wb_root.find(f"{{{NS_MAIN}}}sheets")
                if sh_parent is not None:
                    for sh in sh_parent.findall(f"{{{NS_MAIN}}}sheet"):
                        rid = sh.attrib.get(f"{{{NS_REL}}}id", "")
                        path = rel_map.get(rid)
                        if path and path in names:
                            sheets.append((sh.attrib.get("name", "Sheet"), sh.attrib.get("state", "visible"), path))
            except Exception as exc:
                result["parse_error"] = f"wb_xml:{type(exc).__name__}"
                return result

        result["sheet_count"] = len(sheets)
        date_xf_str = {str(i) for i in date_xf_indices}
        ss_len = len(shared_strings)
        cat_counts: Counter[str] = Counter()
        benign_counts: Counter[str] = Counter()
        date1904_active = 0

        for sh_name_raw, sh_state, sh_path in sheets:
            sh_name = redact_pii(sh_name_raw) or "Sheet"
            try:
                if zf.getinfo(sh_path).file_size > max_sheet_xml_bytes:
                    result["skipped_oversize_sheets"] += 1
                    continue
                sh_root = ET.fromstring(zf.read(sh_path))
            except Exception:
                continue

            shared_anchors: dict[str, tuple[str, str]] = {}
            array_ranges = _RangeFormulaIndex()
            shared_ranges = _RangeFormulaIndex()
            col_headers: dict[int, list[str]] = defaultdict(list)
            row_labels: dict[int, list[str]] = defaultdict(list)
            col_num_counts: Counter[int] = Counter()
            row_nonempty_counts: Counter[int] = Counter()
            pending_errors: list[tuple[str, int, int, str, bool, str | None, str]] = []
            pending_big_nums: list[tuple[str, int, int, str, float]] = []
            pending_date_cells: list[tuple[int, int]] = []

            for c in sh_root.iter(TAG_C):
                attrib = c.attrib
                ref = attrib.get("r")
                if not ref:
                    continue
                i = 0
                rlen = len(ref)
                while i < rlen and ref[i] >= "A":
                    i += 1
                if i == 0 or i == rlen:
                    continue
                try:
                    r_idx = int(ref[i:])
                except ValueError:
                    continue
                c_idx = _col_to_idx(ref[:i])
                result["total_cells"] += 1

                if array_ranges:
                    array_ranges.advance_row(r_idx)
                if shared_ranges:
                    shared_ranges.advance_row(r_idx)

                ctype = attrib.get("t", "n")
                s_attr = attrib.get("s")
                is_date_style = bool(date_xf_str and s_attr and s_attr in date_xf_str)

                f_el = v_el = is_el = None
                for ch in c:
                    tg = ch.tag
                    if tg == TAG_V:
                        v_el = ch
                    elif tg == TAG_F:
                        f_el = ch
                    elif tg == TAG_IS:
                        is_el = ch

                has_formula = f_el is not None
                f_text: str | None = None
                if has_formula:
                    result["formula_cells"] += 1
                    f_type = f_el.attrib.get("t")
                    f_ref_attr = f_el.attrib.get("ref")
                    raw_f = (f_el.text or "").strip()
                    if f_type == "shared":
                        si = f_el.attrib.get("si")
                        if raw_f and si is not None:
                            shared_anchors[si] = (ref, raw_f)
                            f_text = raw_f
                            if f_ref_attr:
                                for r1, c1, r2, c2 in _parse_cell_range(f_ref_attr):
                                    if not (r1 == r2 == r_idx and c1 == c2 == c_idx):
                                        shared_ranges.add(r1, c1, r2, c2, ref, raw_f)
                        elif raw_f and f_ref_attr:
                            f_text = raw_f
                            for r1, c1, r2, c2 in _parse_cell_range(f_ref_attr):
                                if not (r1 == r2 == r_idx and c1 == c2 == c_idx):
                                    array_ranges.add(r1, c1, r2, c2, ref, raw_f)
                        elif si is not None and si in shared_anchors:
                            anc_ref, anc_f = shared_anchors[si]
                            f_text = _shift_formula(anc_f, anc_ref, ref)
                        else:
                            hit = shared_ranges.find(r_idx, c_idx) if shared_ranges else None
                            if hit is not None:
                                anc_ref, anc_f = hit
                                f_text = _shift_formula(anc_f, anc_ref, ref)
                            else:
                                f_text = "<shared_unresolved>"
                    else:
                        f_text = raw_f
                        if f_type in ("array", "dataTable") and f_ref_attr:
                            for r1, c1, r2, c2 in _parse_cell_range(f_ref_attr):
                                if not (r1 == r2 == r_idx and c1 == c2 == c_idx):
                                    array_ranges.add(r1, c1, r2, c2, ref, raw_f)
                elif array_ranges:
                    hit = array_ranges.find(r_idx, c_idx)
                    if hit is not None:
                        has_formula = True
                        f_text = hit[1]
                        result["formula_cells"] += 1

                val_str: str | None = None
                if ctype == "s":
                    if v_el is not None and v_el.text and v_el.text.isdigit():
                        sidx = int(v_el.text)
                        if 0 <= sidx < ss_len:
                            val_str = shared_strings[sidx]
                elif ctype == "inlineStr":
                    if is_el is not None:
                        val_str = "".join(t.text or "" for t in is_el.iter(TAG_T))
                elif ctype == "str":
                    val_str = v_el.text if v_el is not None else ""
                elif ctype == "e":
                    val_str = (v_el.text or "").strip() if v_el is not None else "#ERR"
                elif ctype == "b":
                    val_str = v_el.text if v_el is not None else ""
                else:
                    if v_el is not None and v_el.text:
                        val_str = v_el.text.strip()
                        try:
                            fv = float(val_str)
                            col_num_counts[c_idx] += 1
                            if is_date_style:
                                if result["date1904"]:
                                    date1904_active += 1
                                pending_date_cells.append((c_idx, r_idx))
                            if (fv >= 1e15 or fv <= -1e15) and not has_formula:
                                pending_big_nums.append((ref, c_idx, r_idx, val_str, fv))
                        except ValueError:
                            pass

                if val_str:
                    row_nonempty_counts[r_idx] += 1
                    if r_idx <= 4 and len(col_headers[c_idx]) < 3:
                        col_headers[c_idx].append(redact_pii(val_str)[:80])
                    if c_idx <= 3 and len(row_labels[r_idx]) < 2:
                        row_labels[r_idx].append(redact_pii(val_str)[:60])

                if ctype == "e":
                    pending_errors.append((ref, c_idx, r_idx, val_str or "#ERR", has_formula, f_text, "t_e"))
                elif ctype in ("s", "inlineStr", "str") and val_str:
                    ts = val_str.strip()
                    if ts in STRICT_LITERAL_ERRORS:
                        pending_errors.append((ref, c_idx, r_idx, ts, has_formula, f_text, "literal_str"))
                    elif r_idx > 1 and "-" in ts and len(ts) <= 10 and GENE_DATE_TEXT_RE.match(ts):
                        pending_date_cells.append((c_idx, r_idx))

            sh_t1 = 0
            sh_saved = 0
            for ref, c_idx, r_idx, err_code, has_f, f_text, src_kind in pending_errors:
                if not has_f:
                    if array_ranges:
                        hit = array_ranges.find_any(r_idx, c_idx)
                        if hit is not None:
                            has_f = True
                            f_text = hit[1]
                            result["formula_cells"] += 1
                    if not has_f and shared_ranges:
                        hit = shared_ranges.find_any(r_idx, c_idx)
                        if hit is not None:
                            has_f = True
                            f_text = _shift_formula(hit[1], hit[0], ref)
                elif f_text == "<shared_unresolved>" and shared_ranges:
                    hit = shared_ranges.find_any(r_idx, c_idx)
                    if hit is not None:
                        f_text = _shift_formula(hit[1], hit[0], ref)
                tier, category, excl = classify_error_cell(
                    err_code=err_code,
                    has_formula=has_f,
                    formula=f_text,
                    src_kind=src_kind,
                    col_num_count=col_num_counts[c_idx],
                    row_nonempty=row_nonempty_counts[r_idx],
                )
                if tier == "EXCLUDED_BENIGN":
                    benign_counts[excl or category] += 1
                    continue
                sh_t1 += 1
                result["tier1_error_cells"] += 1
                cat_counts[category] += 1
                if sh_saved < max_findings_per_sheet:
                    sh_saved += 1
                    result["findings"].append({
                        "sheet": sh_name,
                        "sheet_state": sh_state,
                        "cell": ref,
                        "category": category,
                        "error_code": err_code,
                        "has_formula": has_f,
                        "formula": redact_pii(f_text)[:220] if f_text else None,
                        "col_header": " | ".join(col_headers.get(c_idx, [])),
                        "row_label": " | ".join(row_labels.get(r_idx, [])),
                    })

            if sh_state != "visible" and sh_t1 > 0:
                result["hidden_sheet_tier1_errors"] += sh_t1
                result["hazards"].append({
                    "hazard_type": "D4_HIDDEN_SHEET_WITH_ERRORS",
                    "subtype": sh_state,
                    "detail": f"{sh_name} ({sh_state}): {sh_t1} Tier-1 errors",
                })

            trunc_saved = 0
            for ref, c_idx, _, raw_s, fv in pending_big_nums:
                hdr = " | ".join(col_headers.get(c_idx, []))
                if ID_HEADER_RE.search(hdr):
                    iv = int(round(fv))
                    if iv >= 10**15 and (iv % 100 == 0 or "e+" in raw_s.lower()):
                        result["id_trunc_cells"] += 1
                        if trunc_saved < 5:
                            trunc_saved += 1
                            result["hazards"].append({
                                "hazard_type": "D3_ID_TRUNCATION",
                                "subtype": "ieee754_15digit",
                                "detail": f"{sh_name}!{ref} ({hdr}): {raw_s}",
                            })

            for c_idx, _ in pending_date_cells:
                hdr = " | ".join(col_headers.get(c_idx, []))
                if GENE_HEADER_RE.search(hdr):
                    result["gene_date_control_cells"] += 1

        if result["date1904"] and date1904_active > 0:
            result["hazards"].append({
                "hazard_type": "D5_DATE1904_ACTIVE",
                "subtype": "date1904",
                "detail": f"{date1904_active} date-formatted cells under 1904 epoch",
            })

        result["tier1_categories"] = dict(cat_counts)
        result["excluded_benign"] = dict(benign_counts)

    return result


def scan_xlsx_file(path: Path, max_file_bytes: int = 25 * 1024 * 1024) -> dict[str, Any]:
    size = path.stat().st_size
    if size > max_file_bytes:
        return {
            "file": path.name,
            "bytes": size,
            "zip_ok": False,
            "parse_error": "oversize_gt_max_bytes",
            "tier1_error_cells": 0,
            "findings": [],
            "hazards": [],
        }
    return scan_xlsx_bytes(path.read_bytes(), source_name=path.name)


def scan_path(target: Path, workers: int = 8) -> dict[str, Any]:
    """Scan a single .xlsx/.xlsm file or recursively scan a directory."""
    if target.is_file():
        files = [target]
    elif target.is_dir():
        files = sorted(
            p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in (".xlsx", ".xlsm")
        )
    else:
        raise FileNotFoundError(errno.ENOENT, "Path not found", str(target))

    results: list[dict[str, Any]] = []
    if len(files) <= 2 or workers <= 1:
        results = [scan_xlsx_file(f) for f in files]
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(workers, len(files))) as ex:
            results = list(ex.map(scan_xlsx_file, files))

    t1_files = sum(1 for r in results if r.get("tier1_error_cells", 0) > 0)
    t1_cells = sum(int(r.get("tier1_error_cells", 0)) for r in results)
    return {
        "files_scanned": len(results),
        "files_with_tier1_errors": t1_files,
        "total_tier1_error_cells": t1_cells,
        "results": results,
    }


def to_sarif(scan_summary: dict[str, Any]) -> dict[str, Any]:
    """Convert scan_path() output into SARIF 2.1.0 for GitHub Code Scanning / editorial CI."""
    rules_seen: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for wb in scan_summary.get("results", []):
        uri = wb.get("file", "unknown.xlsx")
        for fnd in wb.get("findings", []):
            cat = fnd["category"]
            if cat not in rules_seen:
                rules_seen[cat] = {
                    "id": cat,
                    "name": cat,
                    "shortDescription": {"text": f"Tier-1 spreadsheet error: {cat}"},
                }
            msg = f"{fnd['sheet']}!{fnd['cell']} evaluated to {fnd['error_code']}"
            if fnd.get("formula"):
                msg += f" (formula={fnd['formula']})"
            sarif_results.append({
                "ruleId": cat,
                "level": "error",
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                        },
                        "logicalLocations": [
                            {"fullyQualifiedName": f"{fnd['sheet']}!{fnd['cell']}", "kind": "cell"}
                        ],
                    }
                ],
            })
        for hz in wb.get("hazards", []):
            ht = hz["hazard_type"]
            if ht not in rules_seen:
                rules_seen[ht] = {
                    "id": ht,
                    "name": ht,
                    "shortDescription": {"text": f"Tier-2 spreadsheet structural hazard: {ht}"},
                }
            sarif_results.append({
                "ruleId": ht,
                "level": "warning",
                "message": {"text": hz["detail"]},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ssr-verify",
                        "version": __version__,
                        "informationUri": "https://simoneresearch.com/errata/",
                        "rules": [rules_seen[k] for k in sorted(rules_seen)],
                    }
                },
                "results": sarif_results,
            }
        ],
    }
