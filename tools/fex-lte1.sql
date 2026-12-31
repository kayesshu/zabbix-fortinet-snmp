-- Zabbix 7.4, MySQL 8 or MariaDB, SQL history. Read only.
-- mysql --table zabbix < fex-lte1.sql
-- Replace example-fex in both queries with the technical host name.
-- Replace lte1 throughout if needed. All rates are in bits per second.
-- Query 1 checks if the reported capacity is fixed or changes in the last day.
SELECT i.key_ AS speed_key, COUNT(s.clock) AS samples_24h,
       MIN(s.value) AS min_bps, MAX(s.value) AS max_bps,
       SUM(CASE WHEN s.value=1000 THEN 1 ELSE 0 END) AS samples_at_1000,
       FROM_UNIXTIME(MAX(s.clock)) AS last_sample
FROM hosts h JOIN items i ON i.hostid=h.hostid
JOIN item_tag t ON t.itemid=i.itemid AND t.tag='interface' AND t.value='lte1'
LEFT JOIN history_uint s ON s.itemid=i.itemid AND s.clock>=UNIX_TIMESTAMP()-86400
WHERE h.host='example-fex' AND i.key_ LIKE 'fex.traffic.speed[%]'
GROUP BY i.itemid,i.key_;

-- Query 2 shows the three most recent stored readings for each metric up to
-- the latest problem second. With no matching event in seven days it uses now.
-- Same-second arrivals and out-of-order data can differ from real-time evaluation.
-- A five-minute lookback limits history reads. The template default is 90%.
WITH metrics AS (
    SELECT i.itemid,i.key_,CASE WHEN i.key_ LIKE 'fex.traffic.speed[%]' THEN 'speed'
      WHEN i.key_ LIKE 'fex.traffic.rx[%]' THEN 'RX' ELSE 'TX' END AS metric
    FROM hosts h JOIN items i ON i.hostid=h.hostid
    JOIN item_tag t ON t.itemid=i.itemid AND t.tag='interface' AND t.value='lte1'
    WHERE h.host='example-fex' AND (i.key_ LIKE 'fex.traffic.speed[%]'
      OR i.key_ LIKE 'fex.traffic.rx[%]' OR i.key_ LIKE 'fex.traffic.tx[%]')
), anchor AS (
    SELECT MAX(e.clock) AS event_clock FROM metrics m
    JOIN functions f ON f.itemid=m.itemid
    JOIN events e ON e.objectid=f.triggerid AND e.source=0 AND e.object=0
    WHERE m.metric='speed' AND e.value=1 AND e.name='High bandwidth on lte1'
      AND e.clock>=UNIX_TIMESTAMP()-604800
), readings AS (
    SELECT m.itemid,s.clock,s.ns,s.value AS bps FROM metrics m CROSS JOIN anchor a
    JOIN history_uint s ON s.itemid=m.itemid
    WHERE m.metric='speed' AND s.clock BETWEEN COALESCE(a.event_clock,UNIX_TIMESTAMP())-300
                                          AND COALESCE(a.event_clock,UNIX_TIMESTAMP())
    UNION ALL
    SELECT m.itemid,s.clock,s.ns,s.value FROM metrics m CROSS JOIN anchor a
    JOIN history s ON s.itemid=m.itemid
    WHERE m.metric IN ('RX','TX') AND s.clock BETWEEN COALESCE(a.event_clock,UNIX_TIMESTAMP())-300
                                                  AND COALESCE(a.event_clock,UNIX_TIMESTAMP())
), ranked AS (
    SELECT itemid,clock,bps,ROW_NUMBER() OVER (PARTITION BY itemid ORDER BY clock DESC,ns DESC) AS rn
    FROM readings
)
SELECT COALESCE(CAST(FROM_UNIXTIME(a.event_clock) AS CHAR),'current') AS reference_time,
       m.metric, m.key_, FROM_UNIXTIME(MAX(r.clock)) AS latest_sample,
       ROUND(MAX(CASE WHEN rn=1 THEN bps END),2) AS latest_bps,
       ROUND(MAX(CASE WHEN rn=2 THEN bps END),2) AS prior_bps,
       ROUND(MAX(CASE WHEN rn=3 THEN bps END),2) AS third_bps
FROM metrics m CROSS JOIN anchor a LEFT JOIN ranked r ON m.itemid=r.itemid AND r.rn<=3
GROUP BY a.event_clock,m.metric,m.itemid,m.key_ ORDER BY m.metric;
