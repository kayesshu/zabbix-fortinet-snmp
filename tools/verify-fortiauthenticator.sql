-- Zabbix 7.4, MySQL 8 / MariaDB. Read only. No credentials or item values except row counts.
-- mysql --table zabbix < verify-fortiauthenticator.sql
SELECT DATABASE() AS selected_db,
 (SELECT COUNT(*) FROM hosts WHERE status=3 AND host='FortiAuthenticator VM by SNMP') AS templates,
 (SELECT COUNT(*) FROM hosts h WHERE h.status=0 AND EXISTS
   (SELECT 1 FROM items i WHERE i.hostid=h.hostid AND i.key_='facvm.uptime' AND i.status=0)) AS active_pilots;

-- The two conventional names also match before linking. Edit for custom names if needed.
SELECT h.hostid,h.host,h.status AS host_status,n.interfaceid,n.main,s.version AS snmp_version,
 s.securitylevel,s.authprotocol,s.privprotocol,s.max_repetitions,
 CASE WHEN s.version=3 AND s.securitylevel=2 AND s.authprotocol=3 AND s.privprotocol=3
      THEN 'PASS' ELSE 'CHECK' END AS v3_authPriv_SHA256_AES256,
 (SELECT COUNT(*) FROM items i WHERE i.hostid=h.hostid AND i.interfaceid=n.interfaceid
    AND i.type=20 AND i.status=0 AND i.flags IN (0,1,4)) AS enabled_snmp
FROM hosts h LEFT JOIN interface n ON n.hostid=h.hostid AND n.type=2
LEFT JOIN interface_snmp s ON s.interfaceid=n.interfaceid
WHERE h.status IN (0,1) AND (h.host IN ('FortiAuthenticator','FortiAuthenticator testing')
 OR h.name IN ('FortiAuthenticator','FortiAuthenticator testing')
 OR EXISTS (SELECT 1 FROM items i WHERE i.hostid=h.hostid AND i.key_='facvm.uptime'))
ORDER BY h.hostid,n.interfaceid;

-- Check the actual item bindings even if a different SNMP interface is primary.
SELECT h.hostid,h.host,SUM(i.type=20) AS direct_snmp,
 SUM(CASE WHEN i.type<>20 THEN 0
          WHEN s.version=3 AND s.securitylevel=2 AND s.authprotocol=3 AND s.privprotocol=3 THEN 0
          ELSE 1 END) AS wrong_security,
 SUM(i.flags=1) AS discovery_rules,SUM(i.flags=4) AS discovered,
 SUM(CASE WHEN r.state=1 THEN 1 ELSE 0 END) AS unsupported,
 SUM(r.itemid IS NULL) AS pending, SUM(i.inventory_link>0) AS linked_fields
FROM hosts h JOIN items i ON i.hostid=h.hostid
LEFT JOIN item_rtdata r ON r.itemid=i.itemid
LEFT JOIN interface_snmp s ON s.interfaceid=i.interfaceid
WHERE h.status=0 AND i.status=0 AND i.flags IN (0,1,4) AND i.key_ LIKE 'facvm.%'
GROUP BY h.hostid,h.host;

SELECT h.hostid,i.key_,
 (SELECT u.value FROM history_uint u WHERE u.itemid=i.itemid ORDER BY u.clock DESC,u.ns DESC LIMIT 1) AS last_rows,
 UNIX_TIMESTAMP()-(SELECT u.clock FROM history_uint u WHERE u.itemid=i.itemid ORDER BY u.clock DESC,u.ns DESC LIMIT 1) AS age_seconds
FROM hosts h JOIN items i ON i.hostid=h.hostid
WHERE h.status=0 AND i.status=0 AND i.key_ IN ('facvm.state.rows','facvm.traffic.rows','facvm.quality.rows')
ORDER BY h.hostid,i.key_;

-- Only numeric history. Walk masters intentionally retain no history.
SELECT h.hostid,CASE WHEN i.flags=0 THEN 'fixed' ELSE SUBSTRING_INDEX(i.key_,'.',2) END AS family,
 COUNT(*) AS numeric_items,
 SUM(CASE WHEN i.value_type=3 THEN EXISTS
     (SELECT 1 FROM history_uint u WHERE u.itemid=i.itemid AND u.clock BETWEEN UNIX_TIMESTAMP()-900 AND UNIX_TIMESTAMP())
     ELSE EXISTS
     (SELECT 1 FROM history f WHERE f.itemid=i.itemid AND f.clock BETWEEN UNIX_TIMESTAMP()-900 AND UNIX_TIMESTAMP())
     END) AS fresh_15m
FROM hosts h JOIN items i ON i.hostid=h.hostid
WHERE h.status=0 AND i.status=0 AND i.flags IN (0,4) AND i.value_type IN (0,3) AND i.key_ LIKE 'facvm.%'
GROUP BY h.hostid,family ORDER BY h.hostid,family;

SELECT h.hostid,CASE v.inventory_mode WHEN 1 THEN 'automatic' WHEN 0 THEN 'manual' ELSE 'disabled' END AS inventory_mode,
 IFNULL(v.type<>'',0) AS has_type,IFNULL(v.name<>'',0) AS has_name,IFNULL(v.os<>'',0) AS has_os,
 IFNULL(v.os_full<>'',0) AS has_os_full,IFNULL(v.serialno_a<>'',0) AS has_serial_a,
 IFNULL(v.model<>'',0) AS has_model,IFNULL(v.vendor<>'',0) AS has_vendor
FROM hosts h LEFT JOIN host_inventory v ON v.hostid=h.hostid
WHERE h.status=0 AND EXISTS (SELECT 1 FROM items i WHERE i.hostid=h.hostid AND i.key_='facvm.uptime');

-- Empty on a healthy pilot. No error strings or SNMP connection details are printed.
SELECT h.hostid,i.key_,CASE WHEN r.itemid IS NULL THEN 'pending' WHEN r.state=1 THEN 'unsupported'
 ELSE 'check security' END AS issue
FROM hosts h JOIN items i ON i.hostid=h.hostid LEFT JOIN item_rtdata r ON r.itemid=i.itemid
LEFT JOIN interface_snmp s ON s.interfaceid=i.interfaceid
WHERE h.status=0 AND i.status=0 AND i.flags IN (0,1,4) AND i.key_ LIKE 'facvm.%'
AND (r.itemid IS NULL OR r.state=1 OR (i.type=20 AND
 COALESCE(s.version=3 AND s.securitylevel=2 AND s.authprotocol=3 AND s.privprotocol=3,0)=0))
ORDER BY h.hostid,i.key_;
