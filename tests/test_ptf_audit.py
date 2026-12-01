from __future__ import annotations

import csv
import shutil
import tempfile
import unittest
from pathlib import Path

from ptf_checker.excel_loader import (
    create_excel_template,
    load_requirements_from_excel,
    normalize_os_release,
)
from ptf_checker.ptf_audit import (
    DEFAULT_IBMI_SQL_PATH,
    DEFAULT_REQUIREMENTS_PATH,
    _select_ibmi_odbc_driver,
    load_requirements_json,
    main as ptf_cli_main,
    read_installed_ptfs_csv,
    run_sql_comparison,
    sync_ibmi_sql_from_requirements,
)


class PtfAuditTests(unittest.TestCase):
    def test_applied_superseded_and_missing_ptfs(self) -> None:
        requirements = load_requirements_json(DEFAULT_REQUIREMENTS_PATH)
        installed = [
            {
                "ptf_product_id": "5770DG1",
                "ptf_identifier": "SJ11641",
                "ptf_loaded_status": "PERMANENTLY APPLIED",
                "ptf_superseded_by_ptf": "",
                "ptf_ipl_action": "NONE",
            },
            {
                "ptf_product_id": "5770DG1",
                "ptf_identifier": "SJ11643",
                "ptf_loaded_status": "SUPERSEDED",
                "ptf_superseded_by_ptf": "SJ12000",
                "ptf_ipl_action": "NONE",
            },
            {
                "ptf_product_id": "5770DG1",
                "ptf_identifier": "SJ12000",
                "ptf_loaded_status": "APPLIED",
                "ptf_superseded_by_ptf": "",
                "ptf_ipl_action": "NONE",
            },
            {
                "ptf_product_id": "5770DG1",
                "ptf_identifier": "SJ11644",
                "ptf_loaded_status": "LOADED",
                "ptf_superseded_by_ptf": "",
                "ptf_ipl_action": "TEMPORARY",
            },
        ]

        summary = run_sql_comparison(requirements=requirements, installed_ptfs=installed)
        by_ptf = {r["required_ptf"]: r for r in summary.rows}

        self.assertEqual(by_ptf["SJ11641"]["compliance_status"], "OK - ZAINSTALOWANY")
        self.assertEqual(by_ptf["SJ11643"]["compliance_status"], "OK - ZASTAPIONY PRZEZ SJ12000")
        self.assertEqual(by_ptf["SJ11644"]["compliance_status"], "WYMAGA ZASTOSOWANIA / IPL")
        self.assertEqual(by_ptf["SJ11645"]["compliance_status"], "BRAK PTF NA SYSTEMIE")
        self.assertFalse(summary.all_compliant)

    def test_excel_template_creation_loading_and_sql_sync(self) -> None:
        self.assertEqual(normalize_os_release("V7R5M0"), "7.5")
        self.assertEqual(normalize_os_release("7.4"), "7.4")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            xlsx_path = tmp_dir / "podatnosci.xlsx"
            create_excel_template(
                xlsx_path,
                [
                    {
                        "fix_id": "FI0141396",
                        "apar": "DT502415",
                        "cve": "CVE-2026-93886",
                        "os_release": "V7R5M0",
                        "product_id": "5770DG1",
                        "ptf_id": "SJ11644",
                        "req_type": "MAIN",
                        "option": "0000",
                        "description": "Testowy opis z apostrofem 'ok'",
                        "active": "TAK",
                    },
                    {
                        "fix_id": "FI9999999",
                        "apar": "DT999999",
                        "cve": "CVE-2026-00000",
                        "os_release": "7.5",
                        "product_id": "5770SS1",
                        "ptf_id": "SJ99999",
                        "req_type": "MAIN",
                        "option": "0000",
                        "description": "Nieaktywny wiersz",
                        "active": "NIE",
                    },
                ],
                overwrite=True,
            )
            reqs = load_requirements_from_excel([xlsx_path])
            self.assertEqual(len(reqs["required_ptfs"]), 1)
            self.assertEqual(reqs["required_ptfs"][0]["os_release"], "7.5")
            self.assertEqual(reqs["required_ptfs"][0]["ptf_id"], "SJ11644")

            sql_copy = tmp_dir / "check_ptf_ibmi.sql"
            shutil.copyfile(DEFAULT_IBMI_SQL_PATH, sql_copy)
            sync_ibmi_sql_from_requirements(reqs, sql_copy)
            sql_text = sql_copy.read_text(encoding="utf-8")
            self.assertIn("SJ11644", sql_text)
            self.assertIn("Testowy opis z apostrofem ''ok''", sql_text)
            self.assertNotIn("SJ99999", sql_text)

    def test_prereq_coreq_excel_parsing(self) -> None:
        prereq_path = Path("Prereq i coreq.xlsx")
        if not prereq_path.exists():
            self.skipTest("Brak pliku Prereq i coreq.xlsx w katalogu testowym")
        reqs = load_requirements_from_excel([prereq_path])
        ptf_ids = {r["ptf_id"] for r in reqs["required_ptfs"]}
        self.assertEqual(len(reqs["required_ptfs"]), 11)
        self.assertIn("SJ08580", ptf_ids)
        self.assertIn("SJ09003", ptf_ids)
        self.assertTrue(all(r["os_release"] == "7.5" for r in reqs["required_ptfs"]))

    def test_csv_system_column_names_and_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            csv_in = tmp_dir / "qsys2_export.csv"
            csv_in.write_text(
                "PRODID,PTFID,LOADSTAT,SUPERCEDE\n"
                "5770DG1,SJ11644,PERMANENTLY APPLIED,\n",
                encoding="utf-8",
            )
            csv_out = tmp_dir / "out.csv"
            html_out = tmp_dir / "out.html"
            db_out = tmp_dir / "audit.db"

            rc_ok = ptf_cli_main(
                [
                    "--no-sync-sql",
                    "--csv",
                    str(csv_in),
                    "--release",
                    "7.5",
                    "--db",
                    str(db_out),
                    "--csv-out",
                    str(csv_out),
                    "--html-out",
                    str(html_out),
                ]
            )
            self.assertEqual(rc_ok, 0)
            self.assertTrue(db_out.exists())
            self.assertTrue(html_out.exists())

            with csv_out.open("r", encoding="utf-8-sig", newline="") as f:
                rows = list(csv.DictReader(f, delimiter=";"))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["required_ptf"], "SJ11644")
            self.assertEqual(rows[0]["compliance_status"], "OK - ZAINSTALOWANY")

            rc_missing = ptf_cli_main(["--no-sync-sql", "--csv", str(csv_in), "--release", "7.6"])
            self.assertEqual(rc_missing, 2)

    def test_sample_csv_readable(self) -> None:
        sample_path = Path("ptf_checker/sample_installed_ptfs.csv")
        rows = read_installed_ptfs_csv(sample_path)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["ptf_identifier"], "SJ11644")

    def test_select_ibmi_odbc_driver(self) -> None:
        self.assertIsNone(_select_ibmi_odbc_driver(["SQL Server"], "IBM i Access ODBC Driver"))
        self.assertEqual(
            _select_ibmi_odbc_driver(["SQL Server", "iSeries Access ODBC Driver"], "IBM i Access ODBC Driver"),
            "iSeries Access ODBC Driver",
        )
        self.assertEqual(
            _select_ibmi_odbc_driver(["IBM i Access ODBC Driver 64-bit"], "IBM i Access ODBC Driver"),
            "IBM i Access ODBC Driver 64-bit",
        )


if __name__ == "__main__":
    unittest.main()
