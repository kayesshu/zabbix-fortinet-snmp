-- Read-only. Run with mysql --table zabbix < check-forti-vm-inventory.sql
-- Change the two host names below if the technical host names differ.
-- Includes disabled items because they can still reserve inventory fields.
SELECT p.target_host, p.new_template,
       CASE WHEN h.hostid IS NULL THEN 'host missing'
            WHEN t.hostid IS NULL THEN 'template missing'
            WHEN n.itemid IS NULL THEN 'no mappings'
            WHEN i.itemid IS NULL THEN 'free'
            WHEN i.templateid=n.itemid THEN 'already linked'
            ELSE 'conflict' END AS mapping_status,
       CASE n.inventory_link WHEN 1 THEN 'Type' WHEN 3 THEN 'Name'
            WHEN 5 THEN 'OS' WHEN 6 THEN 'OS (Full details)'
            WHEN 8 THEN 'Serial number A' WHEN 29 THEN 'Model'
            WHEN 31 THEN 'Vendor' END AS inventory_field,
       n.key_ AS new_key, i.key_ AS current_key,
       CASE WHEN i.itemid IS NULL THEN NULL
            ELSE COALESCE(src.host,'host item') END AS current_source,
       CASE i.status WHEN 0 THEN 'enabled' WHEN 1 THEN 'disabled' END AS current_status
FROM (
  SELECT 'FortiAnalyzer' AS target_host, 'FortiAnalyzer VM by SNMP' AS new_template
  UNION ALL SELECT 'FortiManager', 'FortiManager VM by SNMP'
) p
LEFT JOIN hosts h ON h.host=p.target_host AND h.status IN (0,1)
LEFT JOIN hosts t ON t.host=p.new_template AND t.status=3
LEFT JOIN items n ON n.hostid=t.hostid AND n.inventory_link>0
LEFT JOIN items i ON i.hostid=h.hostid AND i.inventory_link=n.inventory_link
LEFT JOIN items parent_item ON parent_item.itemid=i.templateid
LEFT JOIN hosts src ON src.hostid=parent_item.hostid
ORDER BY p.target_host,n.inventory_link;
