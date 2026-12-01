# Audyt PTF IBM i (Python + SQL + Excel)

Moduł [check_ptf.py](file:///c:/Users/voyte/Desktop/IBM%20podatno%C5%9Bci/check_ptf.py) pobiera wymagane PTF-y z pliku **Excel (`.xlsx`)**, automatycznie aktualizuje skrypt SQL [check_ptf_ibmi.sql](file:///c:/Users/voyte/Desktop/IBM%20podatno%C5%9Bci/ptf_checker/sql/check_ptf_ibmi.sql) oraz porównuje je ze stanem zainstalowanym na systemie IBM i (`QSYS2.PTF_INFO` i `QSYS2.GROUP_PTF_INFO`).

## Jak wpisywać nowe podatności w Excelu

Program obsługuje dwa sposoby wpisywania danych w plikach `.xlsx`:

1. **Tabela w [podatnosci_ptf.xlsx](file:///c:/Users/voyte/Desktop/IBM%20podatno%C5%9Bci/podatnosci_ptf.xlsx)** (arkusz `Podatnosci`):
   - Dopisujesz kolejne wiersze z kolumnami: `fix_id`, `apar`, `cve`, `os_release` (`7.5` lub `V7R5M0`), `product_id` (`5770DG1`), `ptf_id` (`SJ11644`), `req_type` (`MAIN`/`PRE`/`DIST`/`CO`), `option`, `description`, `active` (`TAK`/`NIE`).
2. **Surowa tabela wklejona ze strony IBM** (tak jak w [Prereq i coreq.xlsx](file:///c:/Users/voyte/Desktop/IBM%20podatno%C5%9Bci/Prereq%20i%20coreq.xlsx)):
   - Możesz wkleić blok `REQ TYPE / LICENSED PROGRAM / RELEASE / PTF/FIX NUMBER` (np. `PRE 5770DG1 V7R5M0 SJ08580 NONE 0000`) do nowego arkusza w Excelu lub osobnego pliku `.xlsx` i przekazać go przez `--excel`.

## Automatyczna synchronizacja z SQL i uruchamianie

### 1. Aktualizacja samego skryptu SQL z Excela
Po zapisaniu zmian w [podatnosci_ptf.xlsx](file:///c:/Users/voyte/Desktop/IBM%20podatno%C5%9Bci/podatnosci_ptf.xlsx):
```powershell
python check_ptf.py --sync-sql
```
Sekcja `WITH required_ptfs (...)` w pliku [check_ptf_ibmi.sql](file:///c:/Users/voyte/Desktop/IBM%20podatno%C5%9Bci/ptf_checker/sql/check_ptf_ibmi.sql) zostanie automatycznie nadpisana danymi z Excela. Możesz też od razu połączyć dane z wielu plików Excela:
```powershell
python check_ptf.py --excel podatnosci_ptf.xlsx --excel "Prereq i coreq.xlsx" --sync-sql
```

### 2. Audyt na żywo z IBM i przez SQL (ODBC / PASE)
*(Każde uruchomienie z Excelem automatycznie aktualizuje również `check_ptf_ibmi.sql`, chyba że podasz `--no-sync-sql`.)*
```powershell
python check_ptf.py --host 10.0.0.10 --user MOJ_USER --password HASLO --html-out raport_ptf.html
```

### 3. Audyt offline z eksportu CSV z `QSYS2.PTF_INFO`
```powershell
python check_ptf.py --csv ptf_checker/sample_installed_ptfs.csv --release 7.5 --csv-out raport_ptf.csv
```

## Kody wyjścia
- `0` — wszystkie wymagane PTF-y są zainstalowane (`APPLIED` / `PERMANENTLY APPLIED` lub zastąpione przez zainstalowany PTF).
- `2` — wykryto brakujący PTF, oczekujący na IPL (`LOADED`), uszkodzony lub wymagający weryfikacji.
