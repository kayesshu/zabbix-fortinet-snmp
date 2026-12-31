# FortiManager VM by SNMP 1.0.0

First stable FortiManager VM release for Zabbix 7.4. The operator confirmed monitoring and all four dashboard pages on the deployment tested with FortiManager VM 7.4.10 build 2778.

- Monitor resource utilization, interface traffic, errors, discards, ADOMs, policy package counts and managed device state.
- The template provides 16 scheduled SNMP checks, five discovery rules and seven automatic inventory mappings. Connection and configuration sync alarms are opt-in.
- A Zabbix 7.4.14 simulation with 12 interfaces, 20 ADOMs and one managed device produced 152 discovered items. Actual counts depend on the SNMP view and configuration.

## Upgrade

Only the description and version changed from 0.1.1. Reimport is optional. To update the version label, export local edits, enable **Update existing** for Templates, skip Template dashboard updates and leave **Delete missing** off. Keep the host linked. From 0.1.0, update Template dashboards as well for the revised layout.

The ZIP includes FortiManager VM 1.0.0, FortiAnalyzer VM 1.0.0, FortiExtender 1.0.1, FortiGate standalone 1.0.0 and FortiSwitch 1.1.0.

[Installation and verification guide](https://github.com/kayesshu/zabbix-fortinet-snmp/blob/fortimanager-v1.0.0/docs/fortimanager.md)
