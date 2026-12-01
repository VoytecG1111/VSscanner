from __future__ import annotations

import argparse
import csv
import html
import json
import re
import sqlite3
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from .excel_loader import create_excel_template, load_requirements_from_excel

PACKAGE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_DIR.parent
DEFAULT_EXCEL_PATH = PROJECT_ROOT / "podatnosci_ptf.xlsx"
DEFAULT_REQUIREMENTS_PATH = PACKAGE_DIR / "required_ptfs.json"
DEFAULT_COMPARE_SQL_PATH = PACKAGE_DIR / "sql" / "compare_sqlite.sql"
DEFAULT_IBMI_SQL_PATH = PACKAGE_DIR / "sql" / "check_ptf_ibmi.sql"

BEGIN_MARKER = "-- <BEGIN_AUTO_REQUIRED_PTFS>"
END_MARKER = "-- <END_AUTO_REQUIRED_PTFS>"

CSV_COLUMN_MAP: dict[str, str] = {
    "ptf_product_id": "ptf_product_id",
    "prodid": "ptf_product_id",
    "product_id": "ptf_product_id",
    "ptf_identifier": "ptf_identifier",
    "ptfid": "ptf_identifier",
    "ptf_id": "ptf_identifier",
    "ptf_loaded_status": "ptf_loaded_status",
    "loadstat": "ptf_loaded_status",
    "ptf_status": "ptf_loaded_status",
    "status": "ptf_loaded_status",
    "ptf_superseded_by_ptf": "ptf_superseded_by_ptf",
    "supercede": "ptf_superseded_by_ptf",
    "superseded_by": "ptf_superseded_by_ptf",
    "ptf_ipl_action": "ptf_ipl_action",
    "iplact": "ptf_ipl_action",
    "ipl_action": "ptf_ipl_action",
}

IBMI_FETCH_PTFS_SQL = """
SELECT
    TRIM(PTF_PRODUCT_ID) AS ptf_product_id,
    TRIM(PTF_IDENTIFIER) AS ptf_identifier,
    TRIM(PTF_LOADED_STATUS) AS ptf_loaded_status,
    COALESCE(TRIM(PTF_SUPERSEDED_BY_PTF), '') AS ptf_superseded_by_ptf,
    COALESCE(TRIM(PTF_IPL_ACTION), '') AS ptf_ipl_action
FROM QSYS2.PTF_INFO
WHERE PTF_PRODUCT_ID IN ({placeholders})
"""

IBMI_FETCH_ENV_SQL = """
SELECT
    TRIM(CAST(HOST_NAME AS VARCHAR(64))) AS host_name,
    TRIM(CAST(OS_VERSION AS VARCHAR(16))) || '.' || TRIM(CAST(OS_RELEASE AS VARCHAR(16))) AS os_level
FROM SYSIBMADM.ENV_SYS_INFO
FETCH FIRST 1 ROW ONLY
"""

IBMI_FETCH_GROUPS_SQL = """
SELECT
    TRIM(PTF_GROUP_NAME) AS ptf_group_name,
    COALESCE(TRIM(PTF_GROUP_DESCRIPTION), '') AS ptf_group_description,
    PTF_GROUP_LEVEL AS ptf_group_level,
    COALESCE(TRIM(PTF_GROUP_STATUS), '') AS ptf_group_status,
    COALESCE(TRIM(PTF_GROUP_TARGET_RELEASE), '') AS ptf_group_target_release
FROM QSYS2.GROUP_PTF_INFO
WHERE PTF_GROUP_NAME IN ({placeholders})
ORDER BY PTF_GROUP_NAME, PTF_GROUP_LEVEL DESC
"""


@dataclass(slots=True)
class AuditSummary:
    advisory: dict[str, Any]
    host_name: str
    os_release: str
    rows: list[dict[str, Any]]
    groups: list[dict[str, Any]]

    @property
    def all_compliant(self) -> bool:
        return bool(self.rows) and all(
            str(r["compliance_status"]).startswith("OK -") for r in self.rows
        )


def _sql_literal(value: str) -> str:
    escaped = value.replace("'", "''")
    return f"'{escaped}'"


def sync_ibmi_sql_from_requirements(
    requirements: dict[str, Any],
    sql_path: Path = DEFAULT_IBMI_SQL_PATH,
) -> Path:
    """Aktualizuje blok required_ptfs w check_ptf_ibmi.sql na podstawie danych wejściowych."""
    req_rows = requirements.get("required_ptfs", [])
    if not req_rows:
        raise ValueError("Brak wierszy required_ptfs do zapisania w skrypcie SQL.")

    value_lines: list[str] = []
    for item in req_rows:
        os_rel = _sql_literal(str(item.get("os_release", "")).strip())
        prod_id = _sql_literal(str(item.get("product_id", "")).strip())
        ptf_id = _sql_literal(str(item.get("ptf_id", "")).strip())
        fix_id = _sql_literal(str(item.get("fix_id", "")).strip())
        apar = _sql_literal(str(item.get("apar", "")).strip())
        cve = _sql_literal(str(item.get("cve", "")).strip())
        req_type = _sql_literal(str(item.get("req_type", "MAIN") or "MAIN").strip())
        ptf_opt = _sql_literal(str(item.get("option", "")).strip())
        desc = _sql_literal(str(item.get("description", "")).strip())
        value_lines.append(
            f"        ({os_rel}, {prod_id}, {ptf_id}, {fix_id}, {apar}, {cve}, {req_type}, {ptf_opt}, {desc})"
        )

    new_block = (
        f"{BEGIN_MARKER}\n"
        "required_ptfs (os_release, product_id, ptf_id, fix_id, apar, cve, req_type, ptf_option, description) AS (\n"
        "    VALUES\n"
        + ",\n".join(value_lines)
        + "\n)\n"
        f"{END_MARKER}"
    )

    content = sql_path.read_text(encoding="utf-8")
    pattern = re.compile(
        rf"{re.escape(BEGIN_MARKER)}.*?{re.escape(END_MARKER)}",
        re.DOTALL,
    )
    if not pattern.search(content):
        raise ValueError(f"Brak znaczników {BEGIN_MARKER} / {END_MARKER} w {sql_path}")

    updated = pattern.sub(lambda _: new_block, content, count=1)
    sql_path.write_text(updated, encoding="utf-8")
    return sql_path


def load_requirements_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if "required_ptfs" not in data or not isinstance(data["required_ptfs"], list):
        raise ValueError(f"Nieprawidłowy format pliku wymagań: {path}")
    cves = ", ".join(data.get("advisory", {}).get("cves", []))
    for item in data["required_ptfs"]:
        item.setdefault("cve", cves)
        item.setdefault("req_type", "MAIN")
        item.setdefault("option", "0000")
    return data


def resolve_requirements(
    excel_paths: list[str] | None = None,
    requirements_json: str | None = None,
) -> tuple[dict[str, Any], list[Path]]:
    """Ładuje wymagania z Excela (.xlsx) lub JSON. Domyślnie preferuje podatnosci_ptf.xlsx."""
    if excel_paths:
        paths = [Path(p) for p in excel_paths]
        return load_requirements_from_excel(paths), paths

    if requirements_json:
        return load_requirements_json(Path(requirements_json)), []

    if DEFAULT_EXCEL_PATH.exists():
        return load_requirements_from_excel([DEFAULT_EXCEL_PATH]), [DEFAULT_EXCEL_PATH]

    return load_requirements_json(DEFAULT_REQUIREMENTS_PATH), []


def read_installed_ptfs_csv(csv_path: Path) -> list[dict[str, str]]:
    """Wczytuje eksport QSYS2.PTF_INFO z pliku CSV (obsługuje nazwy SQL i systemowe IBM i)."""
    if not csv_path.exists():
        raise FileNotFoundError(f"Nie znaleziono pliku CSV: {csv_path}")

    raw_bytes = csv_path.read_bytes()
    text = ""
    for enc in ("utf-8-sig", "utf-8", "cp1250", "latin-1"):
        try:
            text = raw_bytes.decode(enc)
            break
        except UnicodeDecodeError:
            continue

    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return []

    sample = "\n".join(lines[:10])
    try:
        delimiter = csv.Sniffer().sniff(sample, delimiters=";,\t").delimiter
    except csv.Error:
        delimiter = ";" if lines[0].count(";") >= lines[0].count(",") else ","

    reader = csv.DictReader(lines, delimiter=delimiter)
    records: list[dict[str, str]] = []
    for row in reader:
        norm = {
            CSV_COLUMN_MAP.get(k.strip().casefold(), k.strip().casefold()): (v or "").strip()
            for k, v in row.items()
            if k is not None
        }
        ptf_id = norm.get("ptf_identifier", "")
        if not ptf_id:
            continue
        records.append(
            {
                "ptf_product_id": norm.get("ptf_product_id", ""),
                "ptf_identifier": ptf_id,
                "ptf_loaded_status": norm.get("ptf_loaded_status", ""),
                "ptf_superseded_by_ptf": norm.get("ptf_superseded_by_ptf", ""),
                "ptf_ipl_action": norm.get("ptf_ipl_action", ""),
            }
        )
    return records


def _select_ibmi_odbc_driver(available_drivers: list[str], preferred: str) -> str | None:
    """Wybiera zainstalowany sterownik ODBC dla IBM i."""
    if not available_drivers:
        return None
    by_cf = {d.casefold(): d for d in available_drivers}
    candidates = [
        preferred,
        "IBM i Access ODBC Driver",
        "IBM i Access ODBC Driver 64-bit",
        "iSeries Access ODBC Driver",
        "Client Access ODBC Driver (32-bit)",
    ]
    for cand in candidates:
        if cand and cand.casefold() in by_cf:
            return by_cf[cand.casefold()]
    for drv in available_drivers:
        cf = drv.casefold()
        if "ibm i" in cf or "iseries" in cf or "as/400" in cf:
            return drv
    return None


def _connect_ibmi(
    dsn: str = "",
    host: str = "",
    user: str = "",
    password: str = "",
    driver: str = "IBM i Access ODBC Driver",
    backend: str = "auto",
) -> tuple[Any, str]:
    """Nawiązuje połączenie SQL z IBM i przez pyodbc lub ibm_db_dbi."""
    if backend in ("auto", "pyodbc"):
        try:
            import pyodbc  # type: ignore

            available_drivers = list(pyodbc.drivers())
            if dsn:
                conn_str = f"DSN={dsn};"
                if user:
                    conn_str += f"UID={user};"
                if password:
                    conn_str += f"PWD={password};"
            elif host:
                selected_driver = _select_ibmi_odbc_driver(available_drivers, driver)
                if not selected_driver:
                    drivers_list = ", ".join(available_drivers) if available_drivers else "brak"
                    raise RuntimeError(
                        "Nie znaleziono sterownika ODBC dla IBM i w tym środowisku Windows (64-bit).\n"
                        f"Zainstalowane sterowniki ODBC: {drivers_list}.\n"
                        "Rozwiązania:\n"
                        "  1. Zainstaluj pakiet 'IBM i Access Client Solutions - Windows Application Package' (sterownik ODBC 64-bit)\n"
                        "     lub wskaż nazwę zainstalowanego sterownika przez --driver \"NAZWA\".\n"
                        "  2. Alternatywnie uruchom zapytanie z ptf_checker/sql/check_ptf_ibmi.sql bezpośrednio w ACS (Run SQL Scripts)\n"
                        "     albo wyeksportuj QSYS2.PTF_INFO do pliku CSV i uruchom: python check_ptf.py --csv eksport.csv"
                    )
                conn_str = f"DRIVER={{{selected_driver}}};SYSTEM={host};"
                if user:
                    conn_str += f"UID={user};"
                if password:
                    conn_str += f"PWD={password};"
            else:
                raise ValueError("Podaj --dsn lub --host dla połączenia ODBC z IBM i.")

            try:
                return pyodbc.connect(conn_str, autocommit=True), "pyodbc"
            except pyodbc.Error as exc:
                if "IM002" in str(exc):
                    sources = pyodbc.dataSources()
                    dsn_info = ", ".join(sources.keys()) if sources else "brak"
                    raise RuntimeError(
                        f"Błąd ODBC [IM002]: Nie odnaleziono źródła danych / sterownika.\n"
                        f"Dostępne DSN (64-bit): {dsn_info}.\n"
                        f"Zainstalowane sterowniki (64-bit): {', '.join(available_drivers) or 'brak'}.\n"
                        "Sprawdź czy sterownik IBM i ODBC (lub DSN) jest zainstalowany w wersji 64-bitowej zgodnej z Pythonem, "
                        "albo użyj trybu offline z eksportem z ACS: python check_ptf.py --csv eksport.csv"
                    ) from exc
                raise
        except ImportError:
            if backend == "pyodbc":
                raise RuntimeError("Brak pakietu 'pyodbc'. Zainstaluj: pip install pyodbc")

    if backend in ("auto", "ibm_db"):
        try:
            import ibm_db_dbi  # type: ignore

            if host:
                conn_str = f"SYSTEM={host};UID={user};PWD={password};"
                return ibm_db_dbi.connect(conn_str, "", ""), "ibm_db"
            return ibm_db_dbi.connect("*LOCAL", user, password), "ibm_db"
        except ImportError as exc:
            raise RuntimeError(
                "Brak sterownika połączenia z IBM i (zainstaluj 'pyodbc' z IBM i Access ODBC Driver "
                "lub 'ibm_db_dbi' na IBM i PASE)."
            ) from exc

    raise ValueError(f"Nieznany backend połączenia: {backend}")


def fetch_from_ibmi_sql(
    product_ids: list[str],
    group_names: list[str],
    dsn: str = "",
    host: str = "",
    user: str = "",
    password: str = "",
    driver: str = "IBM i Access ODBC Driver",
    backend: str = "auto",
) -> tuple[str, str, list[dict[str, str]], list[dict[str, Any]]]:
    """Pobiera na żywo z IBM i przez SQL: wersję OS, stan PTF-ów (QSYS2.PTF_INFO) i grup PTF."""
    conn, _ = _connect_ibmi(
        dsn=dsn,
        host=host,
        user=user,
        password=password,
        driver=driver,
        backend=backend,
    )
    try:
        cur = conn.cursor()

        host_name = host or dsn or "IBM i"
        os_level = ""
        cur.execute(IBMI_FETCH_ENV_SQL)
        env_row = cur.fetchone()
        if env_row:
            host_name = str(env_row[0]).strip()
            os_level = str(env_row[1]).strip()

        unique_products = sorted({p.strip().upper() for p in product_ids if p.strip()})
        placeholders = ", ".join("?" for _ in unique_products)
        cur.execute(IBMI_FETCH_PTFS_SQL.format(placeholders=placeholders), unique_products)
        installed_rows: list[dict[str, str]] = []
        for row in cur.fetchall():
            installed_rows.append(
                {
                    "ptf_product_id": str(row[0] or "").strip(),
                    "ptf_identifier": str(row[1] or "").strip(),
                    "ptf_loaded_status": str(row[2] or "").strip(),
                    "ptf_superseded_by_ptf": str(row[3] or "").strip(),
                    "ptf_ipl_action": str(row[4] or "").strip(),
                }
            )

        group_rows: list[dict[str, Any]] = []
        unique_groups = sorted({g.strip().upper() for g in group_names if g.strip()})
        if unique_groups:
            g_placeholders = ", ".join("?" for _ in unique_groups)
            cur.execute(IBMI_FETCH_GROUPS_SQL.format(placeholders=g_placeholders), unique_groups)
            for row in cur.fetchall():
                group_rows.append(
                    {
                        "ptf_group_name": str(row[0] or "").strip(),
                        "ptf_group_description": str(row[1] or "").strip(),
                        "ptf_group_level": row[2],
                        "ptf_group_status": str(row[3] or "").strip(),
                        "ptf_group_target_release": str(row[4] or "").strip(),
                    }
                )
        return host_name, os_level, installed_rows, group_rows
    finally:
        conn.close()


def init_sqlite_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        DROP TABLE IF EXISTS required_ptfs;
        DROP TABLE IF EXISTS installed_ptfs;
        DROP TABLE IF EXISTS ptf_groups;

        CREATE TABLE required_ptfs (
            os_release TEXT NOT NULL,
            product_id TEXT NOT NULL,
            ptf_id TEXT NOT NULL,
            fix_id TEXT DEFAULT '',
            apar TEXT DEFAULT '',
            cve TEXT DEFAULT '',
            req_type TEXT DEFAULT 'MAIN',
            ptf_option TEXT DEFAULT '',
            description TEXT DEFAULT ''
        );

        CREATE TABLE installed_ptfs (
            ptf_product_id TEXT NOT NULL,
            ptf_identifier TEXT NOT NULL,
            ptf_loaded_status TEXT DEFAULT '',
            ptf_superseded_by_ptf TEXT DEFAULT '',
            ptf_ipl_action TEXT DEFAULT ''
        );

        CREATE TABLE ptf_groups (
            ptf_group_name TEXT NOT NULL,
            ptf_group_description TEXT DEFAULT '',
            ptf_group_level INTEGER,
            ptf_group_status TEXT DEFAULT '',
            ptf_group_target_release TEXT DEFAULT ''
        );

        CREATE INDEX idx_installed_ptf ON installed_ptfs (ptf_product_id, ptf_identifier);
        """
    )


def run_sql_comparison(
    requirements: dict[str, Any],
    installed_ptfs: list[dict[str, str]],
    os_release: str = "",
    host_name: str = "system-lokalny",
    groups: list[dict[str, Any]] | None = None,
    sqlite_db_path: Path | None = None,
    compare_sql_path: Path = DEFAULT_COMPARE_SQL_PATH,
) -> AuditSummary:
    """Ładuje wymagania i stan systemu do SQLite i wykonuje porównanie zapytaniem SQL."""
    db_target = str(sqlite_db_path) if sqlite_db_path else ":memory:"
    conn = sqlite3.connect(db_target)
    conn.row_factory = sqlite3.Row
    try:
        init_sqlite_schema(conn)

        req_rows = [
            (
                str(item.get("os_release", "")).strip(),
                str(item.get("product_id", "")).strip(),
                str(item.get("ptf_id", "")).strip(),
                str(item.get("fix_id", "")).strip(),
                str(item.get("apar", "")).strip(),
                str(item.get("cve", "")).strip(),
                str(item.get("req_type", "MAIN") or "MAIN").strip(),
                str(item.get("option", "")).strip(),
                str(item.get("description", "")).strip(),
            )
            for item in requirements.get("required_ptfs", [])
        ]
        conn.executemany(
            """
            INSERT INTO required_ptfs (
                os_release, product_id, ptf_id, fix_id, apar, cve, req_type, ptf_option, description
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            req_rows,
        )

        inst_rows = [
            (
                item.get("ptf_product_id", ""),
                item.get("ptf_identifier", ""),
                item.get("ptf_loaded_status", ""),
                item.get("ptf_superseded_by_ptf", ""),
                item.get("ptf_ipl_action", ""),
            )
            for item in installed_ptfs
        ]
        conn.executemany(
            """
            INSERT INTO installed_ptfs (
                ptf_product_id, ptf_identifier, ptf_loaded_status, ptf_superseded_by_ptf, ptf_ipl_action
            ) VALUES (?, ?, ?, ?, ?)
            """,
            inst_rows,
        )

        if groups:
            conn.executemany(
                """
                INSERT INTO ptf_groups (
                    ptf_group_name, ptf_group_description, ptf_group_level, ptf_group_status, ptf_group_target_release
                ) VALUES (?, ?, ?, ?, ?)
                """,
                [
                    (
                        g.get("ptf_group_name", ""),
                        g.get("ptf_group_description", ""),
                        g.get("ptf_group_level"),
                        g.get("ptf_group_status", ""),
                        g.get("ptf_group_target_release", ""),
                    )
                    for g in groups
                ],
            )
        conn.commit()

        sql_query = compare_sql_path.read_text(encoding="utf-8")
        cursor = conn.execute(sql_query, {"os_release": os_release.strip()})
        compared = [dict(row) for row in cursor.fetchall()]

        return AuditSummary(
            advisory=dict(requirements.get("advisory", {})),
            host_name=host_name,
            os_release=os_release,
            rows=compared,
            groups=groups or [],
        )
    finally:
        conn.close()


def print_audit_report(summary: AuditSummary) -> None:
    adv = summary.advisory
    print("=" * 78)
    print(
        f"AUDYT PTF IBM i — {adv.get('fix_id', '')} / APAR {adv.get('apar', '')} "
        f"({adv.get('product_id', '')} {adv.get('product_name', '')})"
    )
    print(f"System: {summary.host_name} | Wersja IBM i: {summary.os_release or 'wszystkie w tabeli'}")
    if adv.get("cves"):
        print(f"CVE: {', '.join(adv['cves'])}")
    if adv.get("url"):
        print(f"Źródło IBM: {adv['url']}")
    print("=" * 78)

    if not summary.rows:
        print("Brak wymaganych PTF-ów pasujących do wybranej wersji systemu.")
        return

    for idx, row in enumerate(summary.rows, start=1):
        status = row["compliance_status"]
        fix_part = f" ({row['fix_id']})" if row.get("fix_id") else ""
        opt_part = f" opc.{row['ptf_option']}" if row.get("ptf_option") else ""
        print(
            f"\n{idx}. [{status}] Wersja {row['os_release'] or '-'} | "
            f"[{row.get('req_type', 'MAIN')}] Produkt {row['product_id']}{opt_part} | "
            f"Wymagany PTF: {row['required_ptf']}{fix_part}"
        )
        print(f"   Status w QSYS2.PTF_INFO: {row['ptf_status']}")
        if row.get("cve"):
            print(f"   CVE: {row['cve']}")
        if row["superseded_by_ptf"]:
            sup_stat = row["superseding_ptf_status"] or "brak wpisu w eksporcie"
            print(f"   Zastąpiony przez: {row['superseded_by_ptf']} (status: {sup_stat})")
        if row["ipl_action"] and row["ipl_action"] != "NONE":
            print(f"   Akcja IPL: {row['ipl_action']}")

    if summary.groups:
        print("\nPowiązane grupy PTF na systemie:")
        for grp in summary.groups:
            print(
                f" - {grp['ptf_group_name']} poziom {grp['ptf_group_level']} "
                f"[{grp['ptf_group_status']}] ({grp['ptf_group_target_release']}) "
                f"- {grp['ptf_group_description']}"
            )


def export_audit_csv(summary: AuditSummary, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "host_name",
        "os_release",
        "req_type",
        "product_id",
        "required_ptf",
        "fix_id",
        "apar",
        "cve",
        "ptf_option",
        "ptf_status",
        "superseded_by_ptf",
        "superseding_ptf_status",
        "ipl_action",
        "compliance_status",
        "description",
    ]
    with output_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for row in summary.rows:
            writer.writerow({"host_name": summary.host_name, **row})
    return output_path


def export_audit_html(summary: AuditSummary, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    adv = summary.advisory

    rows_html: list[str] = []
    for r in summary.rows:
        comp = str(r["compliance_status"])
        cls = "ok" if comp.startswith("OK -") else ("warn" if "WERYFIKACJI" in comp or "IPL" in comp else "err")
        rows_html.append(
            "<tr>"
            f'<td><span class="badge {cls}">{html.escape(comp)}</span></td>'
            f"<td>{html.escape(str(r['os_release']))}</td>"
            f"<td>{html.escape(str(r.get('req_type', 'MAIN')))}</td>"
            f"<td><code>{html.escape(str(r['product_id']))}</code></td>"
            f"<td><strong>{html.escape(str(r['required_ptf']))}</strong>"
            + (f" ({html.escape(str(r['fix_id']))})" if r.get("fix_id") else "")
            + "</td>"
            f"<td>{html.escape(str(r.get('cve') or '-'))}</td>"
            f"<td>{html.escape(str(r['ptf_status']))}</td>"
            f"<td>{html.escape(str(r['superseded_by_ptf'] or '-'))}"
            + (f" ({html.escape(str(r['superseding_ptf_status']))})" if r["superseding_ptf_status"] else "")
            + "</td>"
            "</tr>"
        )

    doc = f"""<!DOCTYPE html>
<html lang="pl">
<head>
<meta charset="utf-8">
<title>Audyt PTF {html.escape(str(adv.get('fix_id', '')))}</title>
<style>
  body {{ font-family: Segoe UI, Arial, sans-serif; margin: 24px; background: #f8fafc; color: #0f172a; }}
  .meta {{ color: #475569; margin-bottom: 16px; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; box-shadow: 0 1px 3px rgba(0,0,0,.08); }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #e2e8f0; text-align: left; font-size: 14px; }}
  th {{ background: #0f172a; color: #fff; }}
  .badge {{ padding: 4px 8px; border-radius: 4px; color: #fff; font-weight: 700; font-size: 12px; }}
  .ok {{ background: #16a34a; }}
  .warn {{ background: #d97706; }}
  .err {{ background: #dc2626; }}
</style>
</head>
<body>
  <h1>Audyt PTF IBM i — {html.escape(str(adv.get('fix_id', '')))} (APAR {html.escape(str(adv.get('apar', '')))})</h1>
  <div class="meta">
    Wygenerowano: {html.escape(generated)} | System: {html.escape(summary.host_name)} |
    Wersja OS: {html.escape(summary.os_release or 'wszystkie')} |
    CVE: {html.escape(', '.join(adv.get('cves', [])))}
  </div>
  <table>
    <thead>
      <tr>
        <th>Zgodność</th><th>IBM i</th><th>Typ</th><th>Produkt</th><th>Wymagany PTF</th><th>CVE</th><th>Status na systemie</th><th>Zastępujący PTF</th>
      </tr>
    </thead>
    <tbody>
      {''.join(rows_html)}
    </tbody>
  </table>
</body>
</html>
"""
    output_path.write_text(doc, encoding="utf-8")
    return output_path


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="check_ptf",
        description="Wczytuje wymagane PTF-y z Excela (.xlsx), automatycznie aktualizuje skrypt SQL IBM i oraz porównuje stan PTF-ów na systemie.",
    )
    parser.add_argument(
        "--excel",
        action="append",
        help="Ścieżka do pliku Excel (.xlsx) z podatnościami / PTF-ami (można podać wiele razy). Domyślnie: podatnosci_ptf.xlsx.",
    )
    parser.add_argument(
        "--requirements",
        help="Alternatywny plik JSON z wymaganymi PTF-ami zamiast Excela.",
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--csv",
        help="Ścieżka do pliku CSV wyeksportowanego z QSYS2.PTF_INFO (np. z IBM i ACS).",
    )
    source.add_argument("--dsn", help="Nazwa źródła ODBC (DSN) dla połączenia na żywo z IBM i.")
    source.add_argument("--host", help="Adres hosta/IP IBM i dla połączenia na żywo.")

    parser.add_argument("--user", default="", help="Użytkownik IBM i (dla --dsn / --host).")
    parser.add_argument("--password", default="", help="Hasło IBM i (dla --dsn / --host).")
    parser.add_argument(
        "--driver",
        default="IBM i Access ODBC Driver",
        help="Nazwa sterownika ODBC (domyślnie: IBM i Access ODBC Driver).",
    )
    parser.add_argument(
        "--backend",
        choices=["auto", "pyodbc", "ibm_db"],
        default="auto",
        help="Biblioteka SQL do połączenia z IBM i.",
    )
    parser.add_argument(
        "--release",
        default="",
        help="Wersja IBM i do filtrowania wymagań przy trybie --csv (np. 7.5). Puste = sprawdź wszystkie.",
    )
    parser.add_argument("--db", help="Opcjonalna ścieżka do zapisu bazy SQLite z wynikami (np. ptf_audit.db).")
    parser.add_argument("--csv-out", help="Zapisz raport porównania do pliku CSV.")
    parser.add_argument("--html-out", help="Zapisz raport porównania do pliku HTML.")
    parser.add_argument(
        "--sync-sql",
        action="store_true",
        help="Zaktualizuj plik ptf_checker/sql/check_ptf_ibmi.sql danymi z Excela i zakończ.",
    )
    parser.add_argument(
        "--no-sync-sql",
        action="store_true",
        help="Nie nadpisuj ptf_checker/sql/check_ptf_ibmi.sql podczas tego uruchomienia.",
    )
    parser.add_argument(
        "--init-excel",
        action="store_true",
        help="Utwórz domyślny szablon podatnosci_ptf.xlsx, jeśli jeszcze nie istnieje.",
    )
    parser.add_argument(
        "--print-sql",
        action="store_true",
        help="Zaktualizuj (jeśli jest Excel) i wypisz gotowy skrypt SQL dla IBM i.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.init_excel:
        seed = load_requirements_json(DEFAULT_REQUIREMENTS_PATH)
        target = Path(args.excel[0]) if args.excel else DEFAULT_EXCEL_PATH
        created = create_excel_template(target, seed["required_ptfs"], overwrite=False)
        print(f"Plik Excel gotowy: {created.resolve()}")
        return 0

    requirements, excel_used = resolve_requirements(
        excel_paths=args.excel,
        requirements_json=args.requirements,
    )

    if excel_used and not args.no_sync_sql:
        sync_ibmi_sql_from_requirements(requirements, DEFAULT_IBMI_SQL_PATH)

    if args.sync_sql:
        if not excel_used:
            sync_ibmi_sql_from_requirements(requirements, DEFAULT_IBMI_SQL_PATH)
        print(
            f"Zaktualizowano {DEFAULT_IBMI_SQL_PATH} ({len(requirements['required_ptfs'])} pozycji PTF)."
        )
        return 0

    if args.print_sql:
        print(DEFAULT_IBMI_SQL_PATH.read_text(encoding="utf-8"))
        return 0

    req_products = [str(r["product_id"]) for r in requirements.get("required_ptfs", [])]
    group_names = [str(g) for g in requirements.get("related_ptf_groups", [])]

    try:
        if args.dsn or args.host:
            host_name, detected_release, installed_ptfs, groups = fetch_from_ibmi_sql(
                product_ids=req_products,
                group_names=group_names,
                dsn=args.dsn or "",
                host=args.host or "",
                user=args.user,
                password=args.password,
                driver=args.driver,
                backend=args.backend,
            )
            os_release = args.release or detected_release
        elif args.csv:
            installed_ptfs = read_installed_ptfs_csv(Path(args.csv))
            host_name = Path(args.csv).stem
            os_release = args.release
            groups = []
        else:
            parser.error("Podaj źródło stanu systemu: --csv <plik.csv>, --dsn <DSN>, --host <IP>, --sync-sql lub --print-sql.")
            return 1
    except (RuntimeError, FileNotFoundError, ValueError) as exc:
        print(f"Błąd: {exc}", file=sys.stderr)
        return 1

    summary = run_sql_comparison(
        requirements=requirements,
        installed_ptfs=installed_ptfs,
        os_release=os_release,
        host_name=host_name,
        groups=groups,
        sqlite_db_path=Path(args.db) if args.db else None,
    )

    print_audit_report(summary)

    if args.csv_out:
        out_csv = export_audit_csv(summary, Path(args.csv_out))
        print(f"\nZapisano CSV: {out_csv.resolve()}")
    if args.html_out:
        out_html = export_audit_html(summary, Path(args.html_out))
        print(f"Zapisano HTML: {out_html.resolve()}")

    return 0 if summary.all_compliant else 2
