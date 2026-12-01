# Audyt PTF IBM i (Python + SQL) — FI0141396 / DT502415

Moduł [check_ptf.py](file:///c:/Users/voyte/Desktop/IBM%20podatno%C5%9Bci/check_ptf.py) porównuje stan zainstalowanych PTF-ów na systemie **IBM i** (widok `QSYS2.PTF_INFO` i `QSYS2.GROUP_PTF_INFO`) z wymaganiami IBM dla **FI0141396** (APAR `DT502415`, produkt `5770DG1` — IBM HTTP Server for i, `CVE-2026-93886`, `CVE-2026-96119`).

## Wymagane PTF-y zdefiniowane w `required_ptfs.json`
- **IBM i 7.3**: `SJ11641` (`FI0141393`)
- **IBM i 7.4**: `SJ11643` (`FI0141395`)
- **IBM i 7.5**: `SJ11644` (`FI0141396`)
- **IBM i 7.6**: `SJ11645` (`FI0141397`)

*(Jeśli chcesz sprawdzić także PTF-y wstępne/towarzyszące lub inne poprawki, możesz dopisać je do `ptf_checker/required_ptfs.json`.)*

## Sposoby uruchomienia

### 1. Bezpośrednio na IBM i przez SQL (ACS Run SQL Scripts)
Skopiuj lub wyświetl gotowy skrypt SQL dla Db2 for i:
```powershell
python check_ptf.py --print-sql
```
Plik znajduje się w `ptf_checker/sql/check_ptf_ibmi.sql` — automatycznie odczytuje wersję OS z `SYSIBMADM.ENV_SYS_INFO`, łączy z `QSYS2.PTF_INFO` (uwzględniając zastąpienia `PTF_SUPERSEDED_BY_PTF`) oraz sprawdza grupy PTF w `QSYS2.GROUP_PTF_INFO`.

### 2. Python łączący się na żywo z IBM i przez SQL (ODBC / PASE)
Wymaga pakietu `pyodbc` (z *IBM i Access ODBC Driver*) lub `ibm_db_dbi` (bezpośrednio w IBM i PASE):
```powershell
python check_ptf.py --host 10.0.0.10 --user MOJ_USER --password HASLO --html-out raport_ptf.html
```
lub przez zapisany DSN ODBC:
```powershell
python check_ptf.py --dsn MOJ_IBMI_DSN --csv-out raport_ptf.csv
```

### 3. Tryb offline (eksport CSV z ACS + analiza SQLite w Pythonie)
Wykonaj na IBM i w ACS:
```sql
SELECT PTF_PRODUCT_ID, PTF_IDENTIFIER, PTF_LOADED_STATUS, PTF_SUPERSEDED_BY_PTF, PTF_IPL_ACTION
FROM QSYS2.PTF_INFO
WHERE PTF_PRODUCT_ID = '5770DG1';
```
Zapisz wynik jako `installed_ptfs.csv`, a następnie uruchom Pythona:
```powershell
python check_ptf.py --csv installed_ptfs.csv --release 7.5 --csv-out raport_ptf.csv --html-out raport_ptf.html
```
Przykładowy plik testowy znajduje się w `ptf_checker/sample_installed_ptfs.csv`.

## Kody wyjścia
- `0` — wszystkie wymagane PTF-y są zainstalowane (`APPLIED` / `PERMANENTLY APPLIED` lub zastąpione przez zainstalowany PTF).
- `2` — wykryto brakujący PTF, oczekujący na IPL (`LOADED`), uszkodzony lub wymagający weryfikacji.
