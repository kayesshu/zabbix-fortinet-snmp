-- Read-only. MySQL 8 or MariaDB with Zabbix 7.4 SQL history storage.
-- mysql --table --database=zabbix < tools/verify-fortiextender.sql
-- The first result is present even when no pilot host is linked.
SELECT DATABASE() AS selected_db,
       COUNT(CASE WHEN h.status=3 AND h.host='FortiExtender by SNMP' THEN 1 END) AS templates,
       COUNT(CASE WHEN h.status=0 AND i.status=0 THEN 1 END) AS active_hosts
FROM items i JOIN hosts h ON h.hostid=i.hostid
WHERE i.key_='fex.uptime' AND i.flags=0;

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
WHERE h.status=0 AND i.status=0 AND i.key_ LIKE 'fex.%' AND i.flags IN (0,1,4)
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
WHERE h.status=0 AND i.flags=0 AND i.key_ LIKE 'fex.%.rows'
ORDER BY h.host,i.key_;

-- Check hourly inventory sources without printing values. Works with both pilot versions.
SELECT h.host, COALESCE(m.key_,i.key_) AS source_key, COUNT(*) AS mapped_items,
       SUM(CASE WHEN i.status=0 AND EXISTS (SELECT 1 FROM history_str x WHERE x.itemid=i.itemid
            AND x.clock>=UNIX_TIMESTAMP()-7200) THEN 1 ELSE 0 END) AS fresh_2h
FROM hosts h JOIN items i ON i.hostid=h.hostid
LEFT JOIN items m ON m.itemid=i.master_itemid
WHERE h.status=0 AND i.flags=0 AND i.inventory_link>0 AND i.value_type=1 AND i.key_ LIKE 'fex.%'
GROUP BY h.host,COALESCE(m.key_,i.key_) ORDER BY h.host,source_key;

-- Counter widths are tags on discovered RX/TX items. Each direction counts once per interface.
-- Check for coverage gaps separately from unsupported items.
SELECT h.host, t.value AS counter_bits,
       CASE WHEN i.key_ LIKE 'fex.traffic.rx[%]' THEN 'rx' ELSE 'tx' END AS direction,
       COUNT(*) AS interfaces,
       SUM(CASE WHEN EXISTS (SELECT 1 FROM history x WHERE x.itemid=i.itemid
                              AND x.clock>=UNIX_TIMESTAMP()-300) THEN 1 ELSE 0 END) AS fresh_5m
FROM hosts h JOIN items i ON i.hostid=h.hostid
JOIN item_tag t ON t.itemid=i.itemid AND t.tag='counter-bits'
WHERE h.status=0 AND i.status=0 AND i.flags=4 AND i.value_type=0
  AND (i.key_ LIKE 'fex.traffic.rx[%]' OR i.key_ LIKE 'fex.traffic.tx[%]')
GROUP BY h.host, t.value, CASE WHEN i.key_ LIKE 'fex.traffic.rx[%]' THEN 'rx' ELSE 'tx' END
ORDER BY h.host, counter_bits, direction;

-- A speed OID can be present while its value is zero or the maximum 32-bit gauge.
-- Check the latest sample for each interface before trusting utilization percentages.
SELECT speeds.host, COUNT(*) AS speed_items, COUNT(speeds.bps) AS fresh_5m,
       SUM(CASE WHEN speeds.bps=0 THEN 1 ELSE 0 END) AS zero_speed,
       SUM(CASE WHEN speeds.bps=4294967295 THEN 1 ELSE 0 END) AS max_gauge
FROM (
    SELECT h.host, i.itemid,
           (SELECT x.value FROM history_uint x WHERE x.itemid=i.itemid
            AND x.clock>=UNIX_TIMESTAMP()-300 ORDER BY x.clock DESC,x.ns DESC LIMIT 1) AS bps
    FROM hosts h JOIN items i ON i.hostid=h.hostid
    WHERE h.status=0 AND i.status=0 AND i.flags=4 AND i.value_type=3
      AND i.key_ LIKE 'fex.traffic.speed[%]'
) speeds
GROUP BY speeds.host ORDER BY speeds.host;

-- Usage sample counts only. Avoid publishing plan details or usage totals.
SELECT h.host,i.key_,
       CASE WHEN i.value_type=3 THEN
          (SELECT COUNT(*) FROM history_uint x WHERE x.itemid=i.itemid AND x.clock>=UNIX_TIMESTAMP()-900)
       ELSE
          (SELECT COUNT(*) FROM history x WHERE x.itemid=i.itemid AND x.clock>=UNIX_TIMESTAMP()-900)
       END AS samples_15m
FROM hosts h JOIN items i ON i.hostid=h.hostid
WHERE h.status=0 AND i.status=0 AND i.flags=4
  AND (i.key_ LIKE 'fex.usage.mb[%]' OR i.key_ LIKE 'fex.usage.percent[%]')
ORDER BY h.host,i.key_;

-- Modem measurements. Empty or unrecognized values are discarded.
SELECT h.host,i.key_,
       (SELECT COUNT(*) FROM history x WHERE x.itemid=i.itemid AND x.clock>=UNIX_TIMESTAMP()-300) AS samples_5m
FROM hosts h JOIN items i ON i.hostid=h.hostid
WHERE h.status=0 AND i.status=0 AND i.flags=4 AND i.value_type=0 AND i.key_ LIKE 'fex.modem.%'
ORDER BY h.host,i.key_;

-- Classify errors without exposing raw SNMP data, device addresses or credentials.
SELECT h.host,i.key_,
       CASE WHEN i.type=20 THEN 'SNMP' WHEN i.flags=1 THEN 'discovery' ELSE 'dependent' END AS item_kind,
       CASE WHEN LOWER(r.error) LIKE '%timeout%' OR LOWER(r.error) LIKE '%timed out%' THEN 'timeout'
            WHEN LOWER(r.error) LIKE '%generror%' THEN 'genError'
            WHEN LOWER(r.error) LIKE '%too big%' OR LOWER(r.error) LIKE '%toobig%' THEN 'tooBig'
            WHEN LOWER(r.error) LIKE '%no such%' OR LOWER(r.error) LIKE '%nosuch%' THEN 'missing OID'
            WHEN LOWER(r.error) LIKE '%not increasing%' THEN 'OID order'
            WHEN LOWER(r.error) LIKE '%preprocessing%' THEN 'preprocessing'
            ELSE 'check Info locally' END AS error_class
FROM hosts h JOIN items i ON i.hostid=h.hostid
JOIN item_rtdata r ON r.itemid=i.itemid
WHERE h.status=0 AND i.status=0 AND i.flags IN (0,1,4) AND i.key_ LIKE 'fex.%' AND r.state=1
ORDER BY h.host,i.key_;

-- Host inventory checks. No serial numbers or other inventory values are printed.
-- Flags show nonempty fields. In manual mode these can be operator-entered values.
SELECT h.host,
       CASE COALESCE(inv.inventory_mode,-1)
         WHEN 1 THEN 'automatic' WHEN 0 THEN 'manual' ELSE 'disabled'
       END AS inventory_mode,
       (SELECT COUNT(DISTINCT i.inventory_link) FROM items i
        WHERE i.hostid=h.hostid AND i.status=0 AND i.flags=0
          AND i.key_ LIKE 'fex.%' AND i.inventory_link>0) AS linked_fields,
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
      AND marker.key_='fex.uptime' AND marker.status=0 AND marker.flags=0
)
ORDER BY h.host;
