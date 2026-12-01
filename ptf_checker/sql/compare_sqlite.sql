-- Zapytanie porównawcze SQLite: porównuje tabelę required_ptfs z installed_ptfs
SELECT
    r.os_release,
    r.req_type,
    r.product_id,
    r.ptf_id AS required_ptf,
    r.fix_id,
    r.apar,
    r.cve,
    r.ptf_option,
    COALESCE(NULLIF(TRIM(p.ptf_loaded_status), ''), 'NOT INSTALLED') AS ptf_status,
    COALESCE(TRIM(p.ptf_superseded_by_ptf), '') AS superseded_by_ptf,
    COALESCE(TRIM(sup.ptf_loaded_status), '') AS superseding_ptf_status,
    COALESCE(TRIM(p.ptf_ipl_action), '') AS ipl_action,
    CASE
        WHEN UPPER(TRIM(COALESCE(p.ptf_loaded_status, ''))) IN ('APPLIED', 'PERMANENTLY APPLIED', 'TEMPORARILY APPLIED')
            THEN 'OK - ZAINSTALOWANY'
        WHEN UPPER(TRIM(COALESCE(p.ptf_loaded_status, ''))) = 'SUPERSEDED'
             AND UPPER(TRIM(COALESCE(sup.ptf_loaded_status, ''))) IN ('APPLIED', 'PERMANENTLY APPLIED', 'TEMPORARILY APPLIED')
            THEN 'OK - ZASTAPIONY PRZEZ ' || TRIM(p.ptf_superseded_by_ptf)
        WHEN UPPER(TRIM(COALESCE(p.ptf_loaded_status, ''))) = 'SUPERSEDED'
             AND TRIM(COALESCE(p.ptf_superseded_by_ptf, '')) <> ''
            THEN 'DO WERYFIKACJI - ZASTAPIONY (' || TRIM(p.ptf_superseded_by_ptf) || ')'
        WHEN UPPER(TRIM(COALESCE(p.ptf_loaded_status, ''))) = 'LOADED'
            THEN 'WYMAGA ZASTOSOWANIA / IPL'
        WHEN UPPER(TRIM(COALESCE(p.ptf_loaded_status, ''))) = 'DAMAGED'
            THEN 'USZKODZONY'
        ELSE 'BRAK PTF NA SYSTEMIE'
    END AS compliance_status,
    r.description
FROM required_ptfs r
LEFT JOIN installed_ptfs p
    ON UPPER(TRIM(p.ptf_product_id)) = UPPER(TRIM(r.product_id))
   AND UPPER(TRIM(p.ptf_identifier)) = UPPER(TRIM(r.ptf_id))
LEFT JOIN installed_ptfs sup
    ON UPPER(TRIM(sup.ptf_product_id)) = UPPER(TRIM(p.ptf_product_id))
   AND UPPER(TRIM(sup.ptf_identifier)) = UPPER(TRIM(p.ptf_superseded_by_ptf))
WHERE (:os_release = '' OR TRIM(r.os_release) = '' OR TRIM(r.os_release) = TRIM(:os_release))
ORDER BY r.os_release, r.req_type, r.product_id, r.ptf_id;
