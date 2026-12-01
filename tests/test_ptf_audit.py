from __future__ import annotations

import csv
import tempfile
import unittest
from pathlib import Path

from ptf_checker.ptf_audit import (
    DEFAULT_REQUIREMENTS_PATH,
    load_requirements,
    main as ptf_cli_main,
    read_installed_ptfs_csv,
    run_sql_comparison,
)


class PtfAuditTests(unittest.TestCase):
    def test_applied_superseded_and_missing_ptfs(self) -> None:
        requirements = load_requirements(DEFAULT_REQUIREMENTS_PATH)
        installed = [
            # 7.3 -> SJ11641 bezpośrednio zastosowany
            {
                "ptf_product_id": "5770DG1",
                "ptf_identifier": "SJ11641",
                "ptf_loaded_status": "PERMANENTLY APPLIED",
                "ptf_superseded_by_ptf": "",
                "ptf_ipl_action": "NONE",
            },
            # 7.4 -> SJ11643 zastąpiony przez SJ12000, który jest APPLIED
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
            # 7.5 -> SJ11644 tylko załadowany (czeka na IPL)
            {
                "ptf_product_id": "5770DG1",
                "ptf_identifier": "SJ11644",
                "ptf_loaded_status": "LOADED",
                "ptf_superseded_by_ptf": "",
                "ptf_ipl_action": "TEMPORARY",
            },
            # 7.6 -> SJ11645 brak w systemie
        ]

        summary = run_sql_comparison(requirements=requirements, installed_ptfs=installed)
        by_ptf = {r["required_ptf"]: r for r in summary.rows}

        self.assertEqual(by_ptf["SJ11641"]["compliance_status"], "OK - ZAINSTALOWANY")
        self.assertEqual(by_ptf["SJ11643"]["compliance_status"], "OK - ZASTAPIONY PRZEZ SJ12000")
        self.assertEqual(by_ptf["SJ11644"]["compliance_status"], "WYMAGA ZASTOSOWANIA / IPL")
        self.assertEqual(by_ptf["SJ11645"]["compliance_status"], "BRAK PTF NA SYSTEMIE")
        self.assertFalse(summary.all_compliant)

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

            # Dla 7.5 SJ11644 jest zainstalowany -> kod wyjścia 0
            rc_ok = ptf_cli_main(
                [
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

            # Dla 7.6 SJ11645 brak -> kod wyjścia 2
            rc_missing = ptf_cli_main(["--csv", str(csv_in), "--release", "7.6"])
            self.assertEqual(rc_missing, 2)

    def test_sample_csv_readable(self) -> None:
        sample_path = Path("ptf_checker/sample_installed_ptfs.csv")
        rows = read_installed_ptfs_csv(sample_path)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["ptf_identifier"], "SJ11644")


if __name__ == "__main__":
    unittest.main()
