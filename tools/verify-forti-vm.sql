-- Read-only. MySQL 8 or MariaDB with Zabbix 7.4 SQL history storage.
-- mysql --table zabbix < tools/verify-forti-vm.sql
-- The first result always includes both products, even before import.
SELECT DATABASE() AS selected_db, products.marker,
       COUNT(CASE WHEN h.status=3 THEN 1 END) AS templates,
       COUNT(CASE WHEN h.status=0 AND i.status=0 THEN 1 END) AS active_hosts
FROM (SELECT 'fazvm.uptime' AS marker UNION ALL SELECT 'fmgvm.uptime') products
LEFT JOIN items i ON i.key_=products.marker AND i.flags=0
LEFT JOIN hosts h ON h.hostid=i.hostid
GROUP BY products.marker ORDER BY products.marker;

SELECT h.host,
       SUM(CASE WHEN i.type=20 THEN 1 ELSE 0 END) AS direct_snmp,
       SUM(CASE WHEN i.type=20 AND i.flags=0 THEN 1 ELSE 0 END) AS base_snmp,
       SUM(CASE WHEN i.type=20 AND i.flags=4 THEN 1 ELSE 0 END) AS discovered_snmp,
       SUM(CASE WHEN i.flags=1 THEN 1 ELSE 0 END) AS discovery_rules,
       SUM(CASE WHEN i.flags=4 THEN 1 ELSE 0 END) AS discovered,
       SUM(CASE WHEN r.state=1 THEN 1 ELSE 0 END) AS unsupported,
       SUM(CASE WHEN r.state IS NULL THEN 1 ELSE 0 END) AS no_runtime_state
FROM hosts h JOIN items i ON i.hostid=h.hostid
LEFT JOIN item_rtdata r ON r.itemid=i.itemid
WHERE h.status=0 AND i.status=0 AND (i.key_ LIKE 'fazvm.%' OR i.key_ LIKE 'fmgvm.%') AND i.flags IN (0,1,4)
GROUP BY h.host ORDER BY h.host;

-- Check each independent discovery path. A normal runtime state alone does not prove a sample arrived.
-- NULL count means no stored sample in 15 minutes. A numeric zero means the walk yielded no usable rows.
SELECT h.host, i.key_,
       CASE WHEN m.itemid IS NULL THEN 'missing' WHEN m.status<>0 THEN 'disabled'
            WHEN mr.state IS NULL THEN 'pending' WHEN mr.state=1 THEN 'unsupported'
            ELSE 'normal' END AS walk_state,
       CASE WHEN d.itemid IS NULL THEN 'missing' WHEN d.status<>0 THEN 'disabled'
            WHEN dr.state IS NULL THEN 'pending' WHEN dr.state=1 THEN 'unsupported'
            ELSE 'normal' END AS discovery_state,
       CASE WHEN i.status<>0 THEN 'disabled' WHEN r.state IS NULL THEN 'pending'
            WHEN r.state=1 THEN 'unsupported' ELSE 'normal' END AS count_state,
       (SELECT x.value FROM history_uint x WHERE x.itemid=i.itemid
          AND x.clock>=UNIX_TIMESTAMP()-900 ORDER BY x.clock DESC,x.ns DESC LIMIT 1) AS last_value,
       (SELECT UNIX_TIMESTAMP()-MAX(x.clock) FROM history_uint x WHERE x.itemid=i.itemid
          AND x.clock>=UNIX_TIMESTAMP()-900) AS age_seconds
FROM hosts h JOIN items i ON i.hostid=h.hostid
LEFT JOIN items m ON m.itemid=i.master_itemid
LEFT JOIN items d ON d.hostid=i.hostid AND d.flags=1 AND d.key_=REPLACE(i.key_,'.rows','.discovery')
LEFT JOIN item_rtdata mr ON mr.itemid=m.itemid
LEFT JOIN item_rtdata dr ON dr.itemid=d.itemid
LEFT JOIN item_rtdata r ON r.itemid=i.itemid
WHERE h.status=0 AND i.flags=0 AND (i.key_ LIKE 'fazvm.%.rows' OR i.key_ LIKE 'fmgvm.%.rows')
ORDER BY h.host,i.key_;


-- Count numeric samples without disclosing measurements. Volume is polled every 15m.
-- Missing optional metrics can be normal. Investigate missing core samples.
SELECT h.host, i.key_,
       CASE WHEN i.value_type=3 THEN
          (SELECT COUNT(*) FROM history_uint x WHERE x.itemid=i.itemid AND x.clock>=UNIX_TIMESTAMP()-1800)
       ELSE
          (SELECT COUNT(*) FROM history x WHERE x.itemid=i.itemid AND x.clock>=UNIX_TIMESTAMP()-1800)
       END AS samples_30m
FROM hosts h JOIN items i ON i.hostid=h.hostid
WHERE h.status=0 AND i.status=0 AND i.flags=0 AND i.value_type IN (0,3)
  AND (i.key_ LIKE 'fazvm.%' OR i.key_ LIKE 'fmgvm.%') AND i.key_ NOT LIKE '%.rows'
ORDER BY h.host,i.key_;

-- Group discovered items without exposing device labels or indices.
SELECT h.host, SUBSTRING_INDEX(i.key_,'[',1) AS metric, COUNT(*) AS items_enabled,
       SUM(CASE WHEN i.value_type=3 AND EXISTS
                  (SELECT 1 FROM history_uint x WHERE x.itemid=i.itemid AND x.clock>=UNIX_TIMESTAMP()-900) THEN 1
                WHEN i.value_type=0 AND EXISTS
                  (SELECT 1 FROM history x WHERE x.itemid=i.itemid AND x.clock>=UNIX_TIMESTAMP()-900) THEN 1
                ELSE 0 END) AS fresh_15m
FROM hosts h JOIN items i ON i.hostid=h.hostid
WHERE h.status=0 AND i.status=0 AND i.flags=4 AND i.value_type IN (0,3)
  AND (i.key_ LIKE 'fazvm.%' OR i.key_ LIKE 'fmgvm.%')
GROUP BY h.host,SUBSTRING_INDEX(i.key_,'[',1)
ORDER BY h.host,metric;

-- Classify errors without exposing raw SNMP data, device addresses or credentials.
SELECT h.host,i.key_,
       CASE WHEN i.type=20 THEN 'SNMP' WHEN i.flags=1 THEN 'discovery' WHEN i.type=15 THEN 'calculated' ELSE 'dependent' END AS item_kind,
       CASE WHEN LOWER(r.error) LIKE '%timeout%' OR LOWER(r.error) LIKE '%timed out%' THEN 'timeout'
            WHEN LOWER(r.error) LIKE '%generror%' THEN 'genError'
            WHEN LOWER(r.error) LIKE '%too big%' OR LOWER(r.error) LIKE '%toobig%' THEN 'tooBig'
            WHEN LOWER(r.error) LIKE '%no such%' OR LOWER(r.error) LIKE '%nosuch%' THEN 'missing OID'
            WHEN LOWER(r.error) LIKE '%not increasing%' THEN 'OID order'
            WHEN LOWER(r.error) LIKE '%preprocessing%' THEN 'preprocessing'
            ELSE 'check Info locally' END AS error_class
FROM hosts h JOIN items i ON i.hostid=h.hostid
JOIN item_rtdata r ON r.itemid=i.itemid
WHERE h.status=0 AND i.status=0 AND i.flags IN (0,1,4) AND (i.key_ LIKE 'fazvm.%' OR i.key_ LIKE 'fmgvm.%') AND r.state=1
ORDER BY h.host,i.key_;

-- Host inventory checks. No serial numbers or other inventory values are printed.
-- Flags show nonempty fields. In manual mode these can be operator-entered values.
SELECT h.host,
       CASE COALESCE(inv.inventory_mode,-1)
         WHEN 1 THEN 'automatic' WHEN 0 THEN 'manual' ELSE 'disabled'
       END AS inventory_mode,
       (SELECT COUNT(DISTINCT i.inventory_link) FROM items i
        WHERE i.hostid=h.hostid AND i.status=0 AND i.flags=0
          AND (i.key_ LIKE 'fazvm.%' OR i.key_ LIKE 'fmgvm.%') AND i.inventory_link>0) AS linked_fields,
       CASE WHEN inv.type<>'' THEN 1 ELSE 0 END AS has_type,
       CASE WHEN inv.name<>'' THEN 1 ELSE 0 END AS has_name,
       CASE WHEN inv.os<>'' THEN 1 ELSE 0 END AS has_os,
       CASE WHEN inv.os_full<>'' THEN 1 ELSE 0 END AS has_os_full,
       CASE WHEN inv.serialno_a<>'' THEN 1 ELSE 0 END AS has_serial_a,
       CASE WHEN inv.model<>'' THEN 1 ELSE 0 END AS has_model,
       CASE WHEN inv.vendor<>'' THEN 1 ELSE 0 END AS has_vendor
FROM hosts h
LEFT JOIN host_inventory inv ON inv.hostid=h.hostid
WHERE h.status=0 AND EXISTS (
    SELECT 1 FROM items marker WHERE marker.hostid=h.hostid
      AND marker.key_ IN ('fazvm.uptime','fmgvm.uptime') AND marker.status=0 AND marker.flags=0
)
ORDER BY h.host;
