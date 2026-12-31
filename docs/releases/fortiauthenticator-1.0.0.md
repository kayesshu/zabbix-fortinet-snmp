# FortiAuthenticator VM by SNMP 1.0.0

First stable FortiAuthenticator VM release for Zabbix 7.4. The operator confirmed the deployment on 8.0.5 build 0235.

- Collect 35 vendor metrics with coverage for RADIUS, LDAP, authentication activity, user and token capacity, FSSO and system health.
- Use one template with 14 scheduled SNMP checks, three interface discovery rules, seven automatic inventory mappings and five dashboard pages.
- Configure the host for SNMPv3 authPriv with SHA-256 and AES-256. The probe requires those settings. The included SQL checks the actual item bindings.
- A Zabbix 7.4.14 lab test with six simulated interfaces yielded 54 discovered items and zero unsupported items. Counts depend on the interfaces exposed by the VM.

## Upgrade

From 0.2.0 the only YAML changes are the description and vendor version. Reimport is optional. Keep the host linked and leave **Delete missing** off. For migration from a FortiGate template, check inventory ownership first.

The ZIP includes FortiAuthenticator VM 1.0.0, FortiManager VM 1.0.0, FortiAnalyzer VM 1.0.0, FortiExtender 1.0.1, FortiGate standalone 1.0.0 and FortiSwitch 1.1.0.

[Installation and verification guide](https://github.com/kayesshu/zabbix-fortinet-snmp/blob/fortiauthenticator-v1.0.0/docs/fortiauthenticator.md)
