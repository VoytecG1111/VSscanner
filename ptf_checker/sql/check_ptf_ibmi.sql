-- ============================================================================
-- IBM i (Db2 for i) SQL: Porównanie stanu PTF z wymaganiami z Excela
-- Sekcja między BEGIN_AUTO_REQUIRED_PTFS i END_AUTO_REQUIRED_PTFS jest
-- automatycznie aktualizowana przez check_ptf.py na podstawie pliku Excel.
-- Do uruchomienia np. w IBM i Access Client Solutions (ACS) -> Run SQL Scripts
-- ============================================================================

WITH sys_env AS (
    SELECT
        TRIM(CAST(HOST_NAME AS VARCHAR(64))) AS host_name,
        TRIM(CAST(OS_VERSION AS VARCHAR(16))) || '.' || TRIM(CAST(OS_RELEASE AS VARCHAR(16))) AS os_level
    FROM SYSIBMADM.ENV_SYS_INFO
    FETCH FIRST 1 ROW ONLY
),
-- <BEGIN_AUTO_REQUIRED_PTFS>
required_ptfs (os_release, product_id, ptf_id, fix_id, apar, cve, req_type, ptf_option, description) AS (
    VALUES
        ('7.3', '5770DG1', 'SJ11641', 'FI0141393', 'DT502415', 'CVE-2026-93886, CVE-2026-96119', 'MAIN', '0000', 'IBM HTTP Server for i - Web Administration GUI security fix'),
        ('7.4', '5770DG1', 'SJ11643', 'FI0141395', 'DT502415', 'CVE-2026-93886, CVE-2026-96119', 'MAIN', '0000', 'IBM HTTP Server for i - Web Administration GUI security fix'),
        ('7.5', '5770DG1', 'SJ11644', 'FI0141396', 'DT502415', 'CVE-2026-93886, CVE-2026-96119', 'MAIN', '0000', 'IBM HTTP Server for i - Web Administration GUI security fix'),
        ('7.6', '5770DG1', 'SJ11645', 'FI0141397', 'DT502415', 'CVE-2026-93886, CVE-2026-96119', 'MAIN', '0000', 'IBM HTTP Server for i - Web Administration GUI security fix')
)
-- <END_AUTO_REQUIRED_PTFS>
SELECT
    e.host_name,
    e.os_level,
    r.req_type,
    r.product_id,
    r.ptf_id AS required_ptf,
    r.fix_id,
    r.apar,
    r.cve,
    r.ptf_option,
    COALESCE(p.PTF_LOADED_STATUS, 'NOT INSTALLED') AS ptf_status,
    COALESCE(p.PTF_SUPERSEDED_BY_PTF, '') AS superseded_by_ptf,
    COALESCE(sup.PTF_LOADED_STATUS, '') AS superseding_ptf_status,
    COALESCE(p.PTF_IPL_ACTION, '') AS ipl_action,
    CASE
        WHEN p.PTF_LOADED_STATUS IN ('APPLIED', 'PERMANENTLY APPLIED', 'TEMPORARILY APPLIED')
            THEN 'OK - ZAINSTALOWANY'
        WHEN p.PTF_LOADED_STATUS = 'SUPERSEDED'
             AND sup.PTF_LOADED_STATUS IN ('APPLIED', 'PERMANENTLY APPLIED', 'TEMPORARILY APPLIED')
            THEN 'OK - ZASTAPIONY PRZEZ ' || TRIM(p.PTF_SUPERSEDED_BY_PTF)
        WHEN p.PTF_LOADED_STATUS = 'SUPERSEDED'
             AND p.PTF_SUPERSEDED_BY_PTF IS NOT NULL
             AND TRIM(p.PTF_SUPERSEDED_BY_PTF) <> ''
            THEN 'DO WERYFIKACJI - ZASTAPIONY (' || TRIM(p.PTF_SUPERSEDED_BY_PTF) || ')'
        WHEN p.PTF_LOADED_STATUS = 'LOADED'
            THEN 'WYMAGA ZASTOSOWANIA / IPL'
        WHEN p.PTF_LOADED_STATUS = 'DAMAGED'
            THEN 'USZKODZONY - WYMAGA PONOWNEGO ZALADOWANIA'
        ELSE 'BRAK PTF NA SYSTEMIE'
    END AS compliance_status,
    r.description
FROM sys_env e
JOIN required_ptfs r
    ON (TRIM(r.os_release) = '' OR r.os_release = e.os_level)
LEFT JOIN QSYS2.PTF_INFO p
    ON UPPER(TRIM(p.PTF_PRODUCT_ID)) = UPPER(r.product_id)
   AND UPPER(TRIM(p.PTF_IDENTIFIER)) = UPPER(r.ptf_id)
LEFT JOIN QSYS2.PTF_INFO sup
    ON UPPER(TRIM(sup.PTF_PRODUCT_ID)) = UPPER(TRIM(p.PTF_PRODUCT_ID))
   AND UPPER(TRIM(sup.PTF_IDENTIFIER)) = UPPER(TRIM(p.PTF_SUPERSEDED_BY_PTF));

-- ============================================================================
-- Pomocnicze zapytanie: stan powiązanych grup PTF (HTTP Server i Security)
-- ============================================================================
SELECT
    PTF_GROUP_NAME,
    PTF_GROUP_DESCRIPTION,
    PTF_GROUP_LEVEL,
    PTF_GROUP_STATUS,
    PTF_GROUP_TARGET_RELEASE
FROM QSYS2.GROUP_PTF_INFO
WHERE PTF_GROUP_NAME IN ('SF99952', 'SF99958', 'SF99738', 'SF99739')
ORDER BY PTF_GROUP_NAME, PTF_GROUP_LEVEL DESC;
