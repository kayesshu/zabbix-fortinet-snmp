-- Read-only on a Zabbix 7.4 test database. Use the fixture host names in docs/testing.md.
SELECT h.host, i.flags, COUNT(*) AS items,
       SUM(CASE WHEN r.state=1 THEN 1 ELSE 0 END) AS unsupported
FROM hosts h JOIN items i ON i.hostid=h.hostid
LEFT JOIN item_rtdata r ON r.itemid=i.itemid
WHERE h.host IN ('lab-fsw','lab-core') AND i.key_ LIKE 'fsw.%'
GROUP BY h.host,i.flags ORDER BY h.host,i.flags;

SELECT h.host, i.key_, COUNT(*) AS samples, AVG(x.value) AS mean_value
FROM hosts h JOIN items i ON i.hostid=h.hostid JOIN history x ON x.itemid=i.itemid
WHERE h.host IN ('lab-fsw','lab-core') AND i.key_ IN
('fsw.mem.percent','fsw.traffic.rx[1]','fsw.traffic.tx[1]',
 'fsw.sensor.temp[7]','fsw.sensor.temp[10]','fsw.sensor.rpm[9]')
GROUP BY h.host,i.key_ ORDER BY h.host,i.key_;

SELECT h.host,i.key_,MIN(x.value) AS minimum_rows,MAX(x.value) AS maximum_rows
FROM hosts h JOIN items i ON i.hostid=h.hostid JOIN history_uint x ON x.itemid=i.itemid
WHERE h.host IN ('lab-fsw','lab-core') AND i.key_ LIKE 'fsw.%.rows'
GROUP BY h.host,i.key_ ORDER BY h.host,i.key_;

SELECT h.host, COUNT(DISTINCT g.graphid) AS discovered_graphs
FROM graphs g JOIN graphs_items gi ON gi.graphid=g.graphid
JOIN items i ON i.itemid=gi.itemid JOIN hosts h ON h.hostid=i.hostid
WHERE h.host IN ('lab-fsw','lab-core') AND g.flags=4 AND i.key_ LIKE 'fsw.%'
GROUP BY h.host;

SELECT DISTINCT h.host, e.eventid, e.name, e.value
FROM events e JOIN functions f ON f.triggerid=e.objectid JOIN items i ON i.itemid=f.itemid
JOIN hosts h ON h.hostid=i.hostid
WHERE e.source=0 AND e.object=0 AND h.host IN ('lab-fsw','lab-core')
ORDER BY h.host,e.eventid;
