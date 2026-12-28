# FortiExtender by SNMP 1.0.0

First stable FortiExtender template for Zabbix 7.4. The operator verified collection, inventory and dashboards on a directly polled 101G running 7.6.5 build 520 with SNMPv2c. Other firmware, models and SNMP views may expose different data.

- One template covers device health, interface state and traffic, errors, discards, modem signal, data usage and seven automatic inventory fields.
- The 101G reported nine interfaces, one modem and one usage row. Zabbix discovered 101 items with zero unsupported. The device used 32-bit octet counters. Keep the default 15-second interval and expect possible gaps at counter wraps.
- Zabbix 7.4.14 lab tests confirmed problem and recovery events for link loss, high bandwidth, sustained errors and sustained discards.

## Upgrade

The 0.3.0 monitoring configuration is unchanged. To display the stable version, import the YAML with **Update existing** enabled and **Delete missing** off. Keep the host linked. Review any local customizations before import.

The ZIP also includes FortiSwitch 1.1.0 and FortiGate standalone 1.0.0. Import only the YAML for each product you monitor.

[Deployment, upgrade and verification guide](https://github.com/kayesshu/zabbix-fortinet-snmp/blob/fortiextender-v1.0.0/docs/fortiextender.md)
