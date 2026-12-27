-- Read-only. Check before updating from the seven-template preview.
-- linked_hosts includes disabled hosts. linked_templates includes child templates.
-- An unused template may still contain custom work. Export it before any removal.
SELECT t.host AS template_name,
       COUNT(CASE WHEN child.status IN (0,1) THEN 1 END) AS linked_hosts,
       COUNT(CASE WHEN child.status=3 THEN 1 END) AS linked_templates,
       COUNT(ht.hostid) AS all_links
FROM hosts t
LEFT JOIN hosts_templates ht ON ht.templateid=t.hostid
LEFT JOIN hosts child ON child.hostid=ht.hostid
WHERE t.status=3 AND t.host IN (
    'FortiSwitch by SNMP',
    'FortiSwitch PoE ports by SNMP',
    'FortiSwitch PoE budget by SNMP',
    'FortiSwitch sensors by SNMP',
    'FortiSwitch hardware by SNMP',
    'FortiSwitch spanning tree by SNMP',
    'FortiSwitch VLANs by SNMP'
)
GROUP BY t.host ORDER BY t.host;
