# FortiGate standalone by SNMP 1.0.0

This is the first stable FortiGate release for Zabbix 7.4. The operator verified collection, inventory, dashboards and triggers on a standalone FG-90G running FortiOS 7.6.9 with SD-WAN and SNMPv3 authPriv. Scope is a single context. Other models, firmware, HA and multi-VDOM deployments require separate validation.

- The template has 17 scheduled SNMP checks, 22 discovery rules, ten dashboard pages and seven automatic inventory fields.
- It covers system and processor load, interface traffic and errors, SD-WAN health and bandwidth, security statistics, sensors, contract inventory and IPsec where available.
- The YAML keeps the 0.3.0 item keys, UUIDs, intervals, preprocessing, dashboards and alerts. Only the vendor version and template description change. No polling changes are needed on an existing 0.3.0 installation.

## Upgrade

Back up any local customizations. Import `fortigate.yaml` using **Update existing**, leave **Delete missing** off and keep host links intact. A 0.3.0 installation only needs this import to display the stable version. When upgrading from earlier builds enable **Create new** for items and review existing inventory field assignments. Leave other vendors' templates separate.

[Installation, inventory and limitations](https://github.com/kayesshu/zabbix-fortinet-snmp/blob/fortigate-v1.0.0/docs/fortigate.md) · [Legacy template comparison](https://github.com/kayesshu/zabbix-fortinet-snmp/blob/fortigate-v1.0.0/docs/fortigate-comparison.md)

Download the YAML directly or use the ZIP for the templates, documentation, probes and read-only SQL. The ZIP also includes FortiSwitch 1.1.0 unchanged. Product tags keep FortiGate releases independent of the earlier FortiSwitch tags.
