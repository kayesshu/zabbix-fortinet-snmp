# FortiAnalyzer VM by SNMP 1.0.0

First stable FortiAnalyzer VM template for Zabbix 7.4. One import covers resource usage, log ingestion and indexing, daily volumes, ADOMs, log sources, forwarding targets, interface monitoring, seven inventory mappings and five dashboard pages.

On FortiAnalyzer VM 7.4.10 build 2778 with direct SNMPv2c polling, the operator verified the dashboard and collection on Zabbix 7.4.14. The host had 19 direct SNMP items, six discovery rules, 210 discovered items and zero unsupported checks after migration. Active forwarding targets were tested in simulation only.

## Upgrade

- From 0.1.1, the description and version change. Keep the existing host linked. To preserve local dashboard edits, skip **Update existing** for Template dashboards.
- From 0.1.0, enable **Update existing** for Templates and Template dashboards to pick up the revised System and Logging layouts. Export customizations first.
- Keep **Delete missing** off. When migrating from another template, check inventory ownership before linking. Disabling an old item can leave its field reserved.

The ZIP contains the four stable imports, guides and tools. FortiManager is a separate pilot on main.

[Installation, field results and verification](https://github.com/kayesshu/zabbix-fortinet-snmp/blob/fortianalyzer-v1.0.0/docs/forti-vm.md)
