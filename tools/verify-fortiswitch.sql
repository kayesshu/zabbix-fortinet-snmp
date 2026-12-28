-- Run from a Linux shell with: mysql --table --database=zabbix < tools/verify-fortiswitch.sql
-- Replace zabbix with the actual schema. No credentials are stored in this file.
SELECT DATABASE() AS selected_db, VERSION() AS server_version,
       COUNT(CASE WHEN h.status=3 THEN 1 END) AS core_templates,
       COUNT(CASE WHEN h.status=0 AND i.status=0 THEN 1 END) AS active_core_hosts,
       COUNT(CASE WHEN h.status=1 OR (h.status=0 AND i.status<>0) THEN 1 END) AS inactive_core_hosts
FROM items i JOIN hosts h ON h.hostid=i.hostid
WHERE i.key_='fsw.uptime' AND i.flags=0;

-- A zero count for core_templates means the core key is missing on templates.
-- active_core_hosts=0 means no monitored host has the enabled core uptime item.
-- The queries below have no results until there are monitored hosts with active fsw.* checks.
-- Read only. Zabbix 7.4 on MySQL 8 or MariaDB 10.11+ with SQL history.
-- Run after 15 min. Only enabled fsw.* checks on monitored hosts.
-- Raw walks deliberately have no history. Verify collection through their dependent checks.
-- Excludes prototype definitions. A missing host means no enabled matching checks were found.
SELECT h.host,
       SUM(CASE WHEN i.flags=4 AND (i.key_ LIKE 'fsw.state.%' OR i.key_ LIKE 'fsw.traffic.%'
               OR i.key_ LIKE 'fsw.quality.%') THEN 1 ELSE 0 END) AS core_discovered,
       SUM(CASE WHEN i.flags=4 THEN 1 ELSE 0 END) AS all_discovered,
       SUM(CASE WHEN i.flags=1 THEN 1 ELSE 0 END) AS lld_rules,
       SUM(CASE WHEN r.state=1 THEN 1 ELSE 0 END) AS unsupported,
       SUM(CASE WHEN r.state IS NULL THEN 1 ELSE 0 END) AS no_state
FROM hosts h JOIN items i ON i.hostid=h.hostid
LEFT JOIN item_rtdata r ON r.itemid=i.itemid
WHERE h.status=0 AND i.status=0 AND i.key_ LIKE 'fsw.%' AND i.flags IN (0,1,4)
GROUP BY h.host ORDER BY h.host;

-- Compare core graphs to twice the count of interfaces with complete traffic and quality data.
SELECT h.host, COUNT(DISTINCT g.graphid) AS core_graphs
FROM hosts h JOIN items i ON i.hostid=h.hostid
JOIN graphs_items gi ON gi.itemid=i.itemid JOIN graphs g ON g.graphid=gi.graphid
WHERE h.status=0 AND i.status=0 AND i.flags=4 AND g.flags=4
  AND (i.key_ LIKE 'fsw.traffic.%' OR i.key_ LIKE 'fsw.quality.%')
GROUP BY h.host ORDER BY h.host;

-- The latest three inventory counts should match the core probe before interface name filters.
SELECT h.host, i.key_,
       (SELECT x.value FROM history_uint x WHERE x.itemid=i.itemid
        AND x.clock>=UNIX_TIMESTAMP()-900 ORDER BY x.clock DESC,x.ns DESC LIMIT 1) AS last_rows_15m
FROM hosts h JOIN items i ON i.hostid=h.hostid
WHERE h.status=0 AND i.status=0 AND i.flags=0 AND i.key_ LIKE 'fsw.%.rows'
ORDER BY h.host,i.key_;

-- Sample continuity over the last ten minutes. Includes zero-valued rates as valid samples.
-- For each one-minute core family, fresh_3m should equal items. Check samples_min_10m
-- after warm-up. A single missing minute warrants investigation if repeated.
WITH recent AS (
 SELECT h.host,i.itemid,
        CASE WHEN i.key_ LIKE 'fsw.state.%' THEN 'state'
             WHEN i.key_ LIKE 'fsw.quality.%' THEN 'quality'
             WHEN i.key_ LIKE 'fsw.traffic.speed%' THEN 'speed'
             WHEN i.key_ LIKE 'fsw.traffic.rx%' THEN 'received'
             WHEN i.key_ LIKE 'fsw.traffic.tx%' THEN 'sent'
             ELSE 'system' END AS family,
        CASE WHEN i.value_type=3 THEN
          (SELECT COUNT(*) FROM history_uint x WHERE x.itemid=i.itemid AND x.clock>=UNIX_TIMESTAMP()-600)
          ELSE (SELECT COUNT(*) FROM history x WHERE x.itemid=i.itemid AND x.clock>=UNIX_TIMESTAMP()-600)
        END AS samples,
        CASE WHEN i.value_type=3 THEN
          (SELECT MAX(x.clock) FROM history_uint x WHERE x.itemid=i.itemid AND x.clock>=UNIX_TIMESTAMP()-600)
          ELSE (SELECT MAX(x.clock) FROM history x WHERE x.itemid=i.itemid AND x.clock>=UNIX_TIMESTAMP()-600)
        END AS newest
 FROM hosts h JOIN items i ON i.hostid=h.hostid
 WHERE h.status=0 AND i.status=0 AND i.value_type IN (0,3)
 AND ((i.flags=4 AND (i.key_ LIKE 'fsw.state.%' OR i.key_ LIKE 'fsw.quality.%' OR i.key_ LIKE 'fsw.traffic.%'))
 OR (i.flags=0 AND i.key_ IN ('fsw.uptime','fsw.cpu','fsw.mem.used','fsw.mem.capacity','fsw.mem.percent')))
)
SELECT host,family,COUNT(*) AS items,
       SUM(CASE WHEN newest>=UNIX_TIMESTAMP()-180 THEN 1 ELSE 0 END) AS fresh_3m,
       MIN(samples) AS samples_min_10m,MAX(samples) AS samples_max_10m
FROM recent GROUP BY host,family ORDER BY host,family;

-- Only unsupported item keys. Inspect the error text locally to avoid sharing raw values.
SELECT h.host,i.key_,i.flags
FROM hosts h JOIN items i ON i.hostid=h.hostid JOIN item_rtdata r ON r.itemid=i.itemid
WHERE h.status=0 AND i.status=0 AND i.key_ LIKE 'fsw.%' AND i.flags IN (0,1,4) AND r.state=1
ORDER BY h.host,i.key_;

-- Host inventory checks. No serial numbers or other inventory values are printed.
-- Flags show nonempty fields. In manual mode these can be operator-entered values.
SELECT h.host,
       CASE COALESCE(inv.inventory_mode,-1)
         WHEN 1 THEN 'automatic' WHEN 0 THEN 'manual' ELSE 'disabled'
       END AS inventory_mode,
       (SELECT COUNT(DISTINCT i.inventory_link) FROM items i
        WHERE i.hostid=h.hostid AND i.status=0 AND i.flags=0
          AND i.key_ LIKE 'fsw.%' AND i.inventory_link>0) AS linked_fields,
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
      AND marker.key_='fsw.uptime' AND marker.status=0 AND marker.flags=0
)
ORDER BY h.host;
