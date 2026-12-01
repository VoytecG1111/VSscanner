from __future__ import annotations

import html
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

EXCEL_COLUMN_ALIASES: dict[str, str] = {
    "fix_id": "fix_id",
    "fix": "fix_id",
    "fixid": "fix_id",
    "id_poprawki": "fix_id",
    "apar": "apar",
    "cve": "cve",
    "cves": "cve",
    "os_release": "os_release",
    "release": "os_release",
    "os": "os_release",
    "wersja_os": "os_release",
    "wersja": "os_release",
    "product_id": "product_id",
    "prodid": "product_id",
    "produkt": "product_id",
    "licensed_program": "product_id",
    "ptf_id": "ptf_id",
    "ptf": "ptf_id",
    "ptfid": "ptf_id",
    "ptf_number": "ptf_id",
    "req_type": "req_type",
    "typ": "req_type",
    "type": "req_type",
    "option": "option",
    "opcja": "option",
    "description": "description",
    "opis": "description",
    "uwagi": "description",
    "active": "active",
    "aktywny": "active",
    "enabled": "active",
}

# Wzorzec linii z IBM Fix Information / Cover Letter:
# np. "PRE  5770DG1  V7R5M0    SJ08580   NONE     0000"
# lub "DIST 5770SS1  V7R5M0    SJ09003   NONE     0003"
IBM_REQ_LINE_RE = re.compile(
    r"^\s*(PRE|DIST|CO|COREQ|IFREQ|REQ|MAIN)\s+"
    r"([A-Z0-9]{7})\s+"
    r"(V\d+R\d+M\d+|\d+\.\d+)\s+"
    r"([A-Z]{2}\d{5})\s+"
    r"(\S+)"
    r"(?:\s+(\S+))?",
    re.IGNORECASE,
)

VRM_RE = re.compile(r"^V(\d+)R(\d+)M\d+$", re.IGNORECASE)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
FI_RE = re.compile(r"\b(FI\d{5,})\b", re.IGNORECASE)
APAR_RE = re.compile(r"\b([A-Z]{2}\d{6})\b")

FALSE_VALUES = {"0", "nie", "no", "false", "n", "wyłączony", "wylaczony", "off"}


def normalize_os_release(raw: str) -> str:
    """Zamienia np. 'V7R5M0' na '7.5' lub zwraca oczyszczone '7.5'."""
    cleaned = raw.replace("\xa0", " ").strip()
    m = VRM_RE.match(cleaned)
    if m:
        return f"{int(m.group(1))}.{int(m.group(2))}"
    return cleaned


def _col_index_from_ref(cell_ref: str) -> int:
    match = re.match(r"([A-Za-z]+)", cell_ref)
    if not match:
        return 0
    col = 0
    for ch in match.group(1).upper():
        col = col * 26 + (ord(ch) - ord("A") + 1)
    return max(0, col - 1)


def _read_xlsx_sheets_fallback(path: Path) -> list[tuple[str, list[list[str]]]]:
    """Czyta wszystkie arkusze z pliku .xlsx bez użycia zewnętrznych bibliotek."""
    ns_main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    ns_rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"

    with zipfile.ZipFile(path, "r") as zf:
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in zf.namelist():
            sst_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in sst_root.findall(f"{{{ns_main}}}si"):
                text_parts = [t.text or "" for t in si.iter(f"{{{ns_main}}}t")]
                shared_strings.append("".join(text_parts))

        # Mapowanie relacji workbooka -> ścieżki arkuszy z zachowaniem nazw zakładek
        sheet_entries: list[tuple[str, str]] = []
        if "xl/workbook.xml" in zf.namelist() and "xl/_rels/workbook.xml.rels" in zf.namelist():
            wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
            rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
            rel_map = {
                rel.attrib.get("Id", ""): rel.attrib.get("Target", "")
                for rel in rels_root
            }
            for sheet_el in wb_root.findall(f".//{{{ns_main}}}sheet"):
                name = sheet_el.attrib.get("name", "Sheet")
                rid = sheet_el.attrib.get(f"{{{ns_rel}}}id", "")
                target = rel_map.get(rid, "").lstrip("/")
                if target and not target.startswith("xl/"):
                    target = f"xl/{target}"
                if target in zf.namelist():
                    sheet_entries.append((name, target))

        if not sheet_entries:
            for name in sorted(zf.namelist()):
                if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", name):
                    sheet_entries.append((Path(name).stem, name))

        result: list[tuple[str, list[list[str]]]] = []
        for sheet_name, xml_path in sheet_entries:
            sheet_root = ET.fromstring(zf.read(xml_path))
            table: list[list[str]] = []
            for row_el in sheet_root.findall(f".//{{{ns_main}}}sheetData/{{{ns_main}}}row"):
                row_values: dict[int, str] = {}
                max_col = -1
                for cell_el in row_el.findall(f"{{{ns_main}}}c"):
                    col_idx = _col_index_from_ref(cell_el.attrib.get("r", "A1"))
                    max_col = max(max_col, col_idx)
                    cell_type = cell_el.attrib.get("t", "")
                    value = ""
                    if cell_type == "inlineStr":
                        value = "".join(t.text or "" for t in cell_el.iter(f"{{{ns_main}}}t"))
                    else:
                        v_el = cell_el.find(f"{{{ns_main}}}v")
                        if v_el is not None and v_el.text is not None:
                            if cell_type == "s":
                                idx = int(v_el.text)
                                value = shared_strings[idx] if 0 <= idx < len(shared_strings) else ""
                            else:
                                value = v_el.text
                    row_values[col_idx] = value.replace("\xa0", " ").strip()
                if max_col >= 0:
                    row_list = [row_values.get(i, "") for i in range(max_col + 1)]
                    if any(cell for cell in row_list):
                        table.append(row_list)
            result.append((sheet_name, table))
        return result


def read_xlsx_sheets(path: Path) -> list[tuple[str, list[list[str]]]]:
    """Zwraca listę (nazwa_arkusza, wiersze) dla pliku .xlsx."""
    try:
        import openpyxl  # type: ignore

        wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
        try:
            sheets: list[tuple[str, list[list[str]]]] = []
            for ws in wb.worksheets:
                rows: list[list[str]] = []
                for raw_row in ws.iter_rows(values_only=True):
                    cleaned = [
                        str(cell).replace("\xa0", " ").strip() if cell is not None else ""
                        for cell in raw_row
                    ]
                    if any(cleaned):
                        rows.append(cleaned)
                sheets.append((ws.title, rows))
            return sheets
        finally:
            wb.close()
    except ImportError:
        return _read_xlsx_sheets_fallback(path)


def _normalize_header(col_name: str) -> str:
    cleaned = col_name.strip().casefold().replace(" ", "_").replace("-", "_")
    return EXCEL_COLUMN_ALIASES.get(cleaned, cleaned)


def _parse_structured_sheet(sheet_name: str, rows: list[list[str]]) -> list[dict[str, str]] | None:
    """Jeśli pierwszy wiersz zawiera rozpoznawalne nagłówki tabeli podatności, parsuje arkusz."""
    if len(rows) < 2:
        return None
    headers = [_normalize_header(c) for c in rows[0]]
    if "ptf_id" not in headers and "product_id" not in headers:
        return None

    parsed: list[dict[str, str]] = []
    for raw_row in rows[1:]:
        row_map = {
            headers[i]: (raw_row[i].strip() if i < len(raw_row) else "")
            for i in range(len(headers))
            if headers[i]
        }
        active_val = row_map.get("active", "").strip().casefold()
        if active_val in FALSE_VALUES:
            continue

        ptf_id = row_map.get("ptf_id", "").upper()
        product_id = row_map.get("product_id", "").upper()
        if not ptf_id or not product_id:
            continue

        parsed.append(
            {
                "os_release": normalize_os_release(row_map.get("os_release", "")),
                "product_id": product_id,
                "ptf_id": ptf_id,
                "fix_id": row_map.get("fix_id", "").upper(),
                "apar": row_map.get("apar", "").upper(),
                "cve": row_map.get("cve", "").upper(),
                "req_type": (row_map.get("req_type", "") or "MAIN").upper(),
                "option": row_map.get("option", ""),
                "description": row_map.get("description", "") or f"Arkusz: {sheet_name}",
            }
        )
    return parsed


def _parse_ibm_cover_sheet(
    sheet_name: str, rows: list[list[str]], source_name: str
) -> list[dict[str, str]]:
    """Parsuje arkusz z wklejoną tabelą IBM PRE/DIST/CO (jak w 'Prereq i coreq.xlsx')."""
    detected_fix = ""
    detected_apar = ""
    detected_cves: list[str] = []

    fi_match = FI_RE.search(sheet_name) or FI_RE.search(source_name)
    if fi_match:
        detected_fix = fi_match.group(1).upper()

    parsed: list[dict[str, str]] = []
    for row in rows:
        joined = " ".join(cell for cell in row if cell).strip()
        if not joined:
            continue

        if not detected_fix:
            m_fi = FI_RE.search(joined)
            if m_fi:
                detected_fix = m_fi.group(1).upper()
        if not detected_apar:
            m_ap = APAR_RE.search(joined)
            if m_ap and not m_ap.group(1).startswith(("SI", "SJ", "MF")):
                detected_apar = m_ap.group(1).upper()
        for cve in CVE_RE.findall(joined):
            if cve.upper() not in detected_cves:
                detected_cves.append(cve.upper())

        m = IBM_REQ_LINE_RE.match(joined)
        if not m:
            continue

        req_type, product_id, rel, ptf_id, min_max, option = (
            m.group(1).upper(),
            m.group(2).upper(),
            normalize_os_release(m.group(3)),
            m.group(4).upper(),
            m.group(5).upper(),
            (m.group(6) or "").strip(),
        )
        desc_parts = [f"Import z {source_name} ({sheet_name})"]
        if min_max and min_max != "NONE":
            desc_parts.append(f"min/max: {min_max}")
        parsed.append(
            {
                "os_release": rel,
                "product_id": product_id,
                "ptf_id": ptf_id,
                "fix_id": detected_fix,
                "apar": detected_apar,
                "cve": ", ".join(detected_cves),
                "req_type": req_type,
                "option": option,
                "description": "; ".join(desc_parts),
            }
        )
    return parsed


def load_requirements_from_excel(excel_paths: list[Path]) -> dict[str, Any]:
    """Wczytuje wymagane PTF-y z jednego lub wielu plików .xlsx (tabele + format IBM PRE/DIST)."""
    all_rows: list[dict[str, str]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    sources_used: list[str] = []
    all_cves: list[str] = []

    for path in excel_paths:
        if not path.exists():
            raise FileNotFoundError(f"Nie znaleziono pliku Excel: {path}")
        sources_used.append(path.name)
        sheets = read_xlsx_sheets(path)
        for sheet_name, rows in sheets:
            if sheet_name.strip().casefold() in ("instrukcja", "readme", "pomoc"):
                continue
            structured = _parse_structured_sheet(sheet_name, rows)
            extracted = (
                structured
                if structured is not None
                else _parse_ibm_cover_sheet(sheet_name, rows, path.name)
            )
            for item in extracted:
                key = (item["os_release"], item["product_id"], item["ptf_id"])
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                all_rows.append(item)
                for cve in CVE_RE.findall(item.get("cve", "")):
                    if cve.upper() not in all_cves:
                        all_cves.append(cve.upper())

    if not all_rows:
        joined = ", ".join(str(p) for p in excel_paths)
        raise ValueError(
            f"Nie znaleziono żadnych wierszy PTF w plikach Excel ({joined}). "
            "Sprawdź nagłówki kolumn (product_id, ptf_id, os_release) lub format IBM PRE/DIST."
        )

    fix_ids = sorted({r["fix_id"] for r in all_rows if r.get("fix_id")})
    apars = sorted({r["apar"] for r in all_rows if r.get("apar")})
    products = sorted({r["product_id"] for r in all_rows if r.get("product_id")})

    return {
        "advisory": {
            "fix_id": ", ".join(fix_ids) if fix_ids else "Excel",
            "apar": ", ".join(apars) if apars else "-",
            "url": "",
            "product_id": ", ".join(products),
            "product_name": f"Źródło Excel: {', '.join(sources_used)}",
            "cves": all_cves,
        },
        "required_ptfs": all_rows,
        "related_ptf_groups": ["SF99952", "SF99958", "SF99738", "SF99739"],
    }


def _col_letter(idx: int) -> str:
    out = ""
    n = idx + 1
    while n > 0:
        n, rem = divmod(n - 1, 26)
        out = chr(65 + rem) + out
    return out


def _build_sheet_xml(rows: list[list[str]], col_widths: list[int]) -> str:
    cols_xml = "".join(
        f'<col min="{i + 1}" max="{i + 1}" width="{w}" customWidth="1"/>'
        for i, w in enumerate(col_widths)
    )
    rows_xml: list[str] = []
    for r_idx, row in enumerate(rows, start=1):
        style_attr = ' s="1"' if r_idx == 1 else ""
        cells_xml: list[str] = []
        for c_idx, val in enumerate(row):
            ref = f"{_col_letter(c_idx)}{r_idx}"
            escaped = html.escape(str(val))
            cells_xml.append(
                f'<c r="{ref}" t="inlineStr"{style_attr}><is><t>{escaped}</t></is></c>'
            )
        rows_xml.append(f'<row r="{r_idx}">{"".join(cells_xml)}</row>')

    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"<cols>{cols_xml}</cols>"
        f"<sheetData>{''.join(rows_xml)}</sheetData>"
        "</worksheet>"
    )


def create_excel_template(
    output_path: Path,
    initial_rows: list[dict[str, str]],
    overwrite: bool = False,
) -> Path:
    """Tworzy gotowy plik Excel (.xlsx) do wpisywania nowych podatności i PTF-ów."""
    if output_path.exists() and not overwrite:
        return output_path

    headers = [
        "fix_id",
        "apar",
        "cve",
        "os_release",
        "product_id",
        "ptf_id",
        "req_type",
        "option",
        "description",
        "active",
    ]
    sheet1_rows: list[list[str]] = [headers]
    for item in initial_rows:
        sheet1_rows.append(
            [
                item.get("fix_id", ""),
                item.get("apar", ""),
                item.get("cve", ""),
                item.get("os_release", ""),
                item.get("product_id", ""),
                item.get("ptf_id", ""),
                item.get("req_type", "MAIN"),
                item.get("option", ""),
                item.get("description", ""),
                item.get("active", "TAK"),
            ]
        )

    guide_rows = [
        ["Kolumna", "Opis", "Przyklad"],
        ["fix_id", "Identyfikator poprawki IBM (np. FI0141396)", "FI0141396"],
        ["apar", "Numer APAR / Known Issue", "DT502415"],
        ["cve", "Numery CVE oddzielone przecinkiem", "CVE-2026-93886, CVE-2026-96119"],
        ["os_release", "Wersja IBM i (np. 7.5 lub V7R5M0)", "7.5"],
        ["product_id", "ID produktu licencjonowanego", "5770DG1"],
        ["ptf_id", "Numer wymaganego PTF", "SJ11644"],
        ["req_type", "MAIN (glowny), PRE, DIST lub CO", "MAIN"],
        ["option", "Opcja produktu (np. 0000, 0003)", "0000"],
        ["description", "Krotki opis podatnosci / biuletynu", "IBM HTTP Server GUI fix"],
        ["active", "TAK = sprawdzaj, NIE = pomin wiersz", "TAK"],
        [
            "WSKAZOWKA",
            "Mozesz tez dodac nowy arkusz i wkleic wprost tabele PRE/DIST ze strony IBM!",
            "PRE 5770DG1 V7R5M0 SJ08580 NONE 0000",
        ],
    ]

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            '<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
            "</Types>",
        )
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            "<sheets>"
            '<sheet name="Podatnosci" sheetId="1" r:id="rId1"/>'
            '<sheet name="Instrukcja" sheetId="2" r:id="rId2"/>'
            "</sheets>"
            "</workbook>",
        )
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
            '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "xl/styles.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<fonts count="2">'
            '<font><sz val="11"/><name val="Calibri"/></font>'
            '<font><b/><color rgb="FFFFFFFF"/><sz val="11"/><name val="Calibri"/></font>'
            "</fonts>"
            '<fills count="3">'
            '<fill><patternFill patternType="none"/></fill>'
            '<fill><patternFill patternType="gray125"/></fill>'
            '<fill><patternFill patternType="solid"><fgColor rgb="FF1E293B"/></patternFill></fill>'
            "</fills>"
            '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
            '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
            '<cellXfs count="2">'
            '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
            '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/>'
            "</cellXfs>"
            "</styleSheet>",
        )
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            _build_sheet_xml(sheet1_rows, [14, 12, 30, 12, 12, 12, 10, 10, 48, 10]),
        )
        zf.writestr(
            "xl/worksheets/sheet2.xml",
            _build_sheet_xml(guide_rows, [18, 60, 42]),
        )
    return output_path
