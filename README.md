# Fortinet SNMP monitoring for Zabbix 7.4

One independent template per product. Import the YAML for each product you monitor and link it to the matching hosts. All six templates use numeric OIDs and can populate seven host inventory fields. FortiAuthenticator requires an SNMPv3 authPriv host interface with SHA-256 and AES-256 for the supported configuration. The other five products support SNMPv2c and SNMPv3 authPriv.

## Downloads

| Product | Version | Zabbix import | Setup and verification |
|---|---|---|---|
| FortiSwitch | 1.1.0 | [fortiswitch.yaml](https://github.com/kayesshu/zabbix-fortinet-snmp/releases/download/v1.1.0/fortiswitch.yaml) | [Deployment](docs/deploy.md) · [Inventory upgrade](docs/deploy.md#automatic-host-inventory) · [SQL](tools/verify-fortiswitch.sql) |
| FortiGate standalone | 1.0.0 | [fortigate.yaml](https://github.com/kayesshu/zabbix-fortinet-snmp/releases/download/fortigate-v1.0.0/fortigate.yaml) | [Deployment](docs/fortigate.md) · [Inventory upgrade](docs/fortigate.md#automatic-host-inventory) · [SQL](tools/verify-fortigate.sql) |
| FortiExtender | 1.0.1 | [fortiextender.yaml](https://github.com/kayesshu/zabbix-fortinet-snmp/releases/download/fortiextender-v1.0.1/fortiextender.yaml) | [Deployment](docs/fortiextender.md) · [Upgrade](docs/fortiextender.md#upgrade-from-100) · [SQL](tools/verify-fortiextender.sql) |
| FortiAnalyzer VM | 1.0.0 | [fortianalyzer.yaml](https://github.com/kayesshu/zabbix-fortinet-snmp/releases/download/fortianalyzer-v1.0.0/fortianalyzer.yaml) | [Deployment](docs/forti-vm.md) · [Inventory check](tools/check-forti-vm-inventory.sql) · [SQL](tools/verify-forti-vm.sql) |
| FortiManager VM | 1.0.0 | [fortimanager.yaml](https://github.com/kayesshu/zabbix-fortinet-snmp/releases/download/fortimanager-v1.0.0/fortimanager.yaml) | [Deployment](docs/fortimanager.md) · [Inventory check](tools/check-forti-vm-inventory.sql) · [SQL](tools/verify-forti-vm.sql) |
| FortiAuthenticator VM | 1.0.0 | [fortiauthenticator.yaml](https://github.com/kayesshu/zabbix-fortinet-snmp/releases/download/fortiauthenticator-v1.0.0/fortiauthenticator.yaml) | [Deployment](docs/fortiauthenticator.md) · [Probe](tools/probe_fortiauthenticator.py) · [SQL](tools/verify-fortiauthenticator.sql) |

[Download all six stable templates with docs and tools](https://github.com/kayesshu/zabbix-fortinet-snmp/releases/download/fortiauthenticator-v1.0.0/zabbix-fortinet-snmp-fortiauthenticator-1.0.0.zip) · [Checksums](https://github.com/kayesshu/zabbix-fortinet-snmp/releases/download/fortiauthenticator-v1.0.0/SHA256SUMS)

Release notes for [FortiAuthenticator 1.0.0](docs/releases/fortiauthenticator-1.0.0.md), [FortiManager 1.0.0](docs/releases/fortimanager-1.0.0.md), [FortiExtender 1.0.1](docs/releases/fortiextender-1.0.1.md), [FortiAnalyzer 1.0.0](docs/releases/fortianalyzer-1.0.0.md), [FortiGate 1.0.0](docs/releases/fortigate-1.0.0.md) and [FortiSwitch 1.1.0](docs/releases/1.1.0.md). [Previous FortiSwitch 1.0.0](https://github.com/kayesshu/zabbix-fortinet-snmp/releases/tag/v1.0.0)

The latest development files are [FortiSwitch](templates/fortiswitch.yaml), [FortiGate](templates/fortigate.yaml), [FortiExtender](templates/fortiextender.yaml), [FortiAnalyzer](templates/fortianalyzer.yaml), [FortiManager](templates/fortimanager.yaml) and [FortiAuthenticator](templates/fortiauthenticator.yaml) on `main`. Extract the ZIP before importing. Keep **Delete missing** off during upgrades.

## FortiAuthenticator VM by SNMP

The operator verified the template on FortiAuthenticator VM 8.0.5 build 0235. Monitor RADIUS, LDAP, authentication failures, user and token capacity, FSSO, system health and interface traffic. The dashboard has five pages. Authentication failure and link-down alerts are opt-in.

Check the [migration guide](docs/fortiauthenticator.md) before replacing an older FortiGate template. The [v3 probe](tools/probe_fortiauthenticator.py) checks the device and the [read-only SQL](tools/verify-fortiauthenticator.sql) checks which SNMP interface Zabbix uses for each item.

## FortiAnalyzer VM by SNMP

The [field check](docs/forti-vm.md#fortianalyzer-100) on 7.4.10 build 2778 confirmed 210 discovered items, seven populated inventory fields and five dashboard pages. Check resource usage, log rates, indexing lag, daily volumes, ADOMs, log sources, forwarding and interfaces. Read the [migration notes](docs/forti-vm.md#inventory-ownership) before linking to a host that already has automatic inventory.

## FortiManager VM by SNMP

The operator verified monitoring and all four dashboard pages on a VM running 7.4.10 build 2778. The template covers resource usage, interfaces, ADOMs, policy packages and managed device status. Connection and synchronization warnings are opt-in.

Start with the [FortiManager guide](docs/fortimanager.md), [standalone probe](tools/probe_forti_vm.py) and [read-only verification SQL](tools/verify-forti-vm.sql).

## FortiExtender by SNMP

Version 1.0.1 skips percentage-based bandwidth warnings by default on numbered LTE interfaces that can report unreliable speeds. Traffic collection and Ethernet alerts continue as before. See the [upgrade instructions](docs/fortiextender.md#upgrade-from-100) and [optional per-interface capacity settings](docs/fortiextender.md#lte-utilization-policy).

The [101G field check](docs/fortiextender.md#101g-field-results) on firmware 7.6.5 build 520 confirmed all five discovery rules, 101 discovered items, zero unsupported items, four dashboard pages and seven populated inventory fields. See the [read-only probe](tools/probe_fortiextender.py) and [verification checklist](docs/fortiextender.md#101g-verification-checklist) for interface, cellular and data usage checks.

## Automatic host inventory

On each host, **Inventory → Automatic** allows mapped items to update Type, Name, Vendor, Model, Serial number A, OS and OS (Full details). Check for field conflicts and preserve existing values before importing. Inventory refreshes hourly. Switch model names cover 110G-FPOE, 124F and 124F-POE. The FortiGate model mapping covers the 90G. FortiExtender reads the model from the device. Each deployment guide describes how to refresh inventory immediately.

## FortiGate standalone by SNMP

The stable release was verified on an FG-90G running FortiOS 7.6.9 with SD-WAN and a single context. It covers system and processor load, interface traffic, SD-WAN health and bandwidth, security counters, sensors, contracts and available IPsec data. It has 17 scheduled SNMP checks and 22 discovery rules. Review the [legacy coverage comparison](docs/fortigate-comparison.md) before migrating from mbdraks. The [FortiGate probe](tools/probe_fortigate.py) supports prompted SNMPv3 with SHA-256 and AES-256.

## FortiSwitch by SNMP

[Deployment guide](docs/deploy.md) · [MIB reference](docs/mibs.md) · [Test results](docs/testing.md)

Monitor a directly reachable FortiSwitch. Link **FortiSwitch by SNMP** once for all triggers, discovery rules, graphs and dashboard pages. [Upgrade from 1.0.0 or 0.2.0](docs/deploy.md#automatic-host-inventory) · [Upgrade from 0.1.0](docs/deploy.md#upgrade-from-010)

### Switch coverage

The template includes 33 fixed items including 15 scheduled SNMP checks, 13 fixed triggers, 11 discovery rules, 10 trigger prototypes, two fixed graphs and a three-page dashboard. Zabbix creates per-interface triggers from prototypes during discovery. Link-down alerts are opt-in per interface.

| Feature | Probe group | Coverage |
|---|---|---|
| System and interfaces | `coreCandidate` | CPU, memory, uptime, firmware, model, state, 64-bit bandwidth, errors and discards |
| PoE ports | `poe` | Detection status and persistent faults by PSE group and port |
| PoE budget | `power` | Rated and consumed watts per main PSE group |
| Sensors | `sensor` | Sensor state, raw values, temperature and fan speed where available |
| Hardware | `hardware` | Fan and power supply operational state |
| Spanning tree | `stp` | Common spanning tree port states |
| VLANs | `vlan` | Static VLAN names by VLAN ID |

Optional walks still run to detect available tables. Empty optional tables create no discovered metrics and require no minimum by default. Set positive inventory minimums for features you depend on.

### First switch installation

1. Configure a read-only SNMP view restricted to the polling server. Use SNMPv3 authPriv where available. SNMPv2c works for a controlled pilot.
2. Run the optional [capability check](docs/deploy.md#check-the-switch) from the polling server. It outputs counts and statuses without hostnames, interface names, raw values or credentials.
3. In **Data collection → Templates → Import**, select [fortiswitch.yaml](templates/fortiswitch.yaml), review the diff and leave **Delete missing** off.
4. Link only **FortiSwitch by SNMP** to one host with an SNMP interface. Check **Monitoring → Latest data** for `fsw.` and compare the three complete row counts to the probe.
5. Verify the dashboard, rates and alerts. Check discovered optional rows against actual capabilities. Follow the [acceptance checklist](docs/deploy.md#acceptance-and-rollback) before retiring existing checks.

The YAML uses numeric OIDs. Production polling requires no Python, shell scripts, local MIB installation or external checks. The optional helper and simulator run separately.

## Validation status

All six stable templates were imported and reimported on **Zabbix 7.4.14**. The switch monitoring in 1.0.0 passed operator acceptance on three physical switches. FortiSwitch inventory was tested with simulated SNMPv2c devices. The FortiGate 1.0.0 monitoring configuration passed field verification with SNMPv3 on an FG-90G. See [switch test details](docs/testing.md) and [FortiExtender lab evidence](docs/fortiextender.md#lab-evidence) for what was measured. Exact firmware, model and SNMP views affect availability. Direct polling of the switch is required. FortiGate controller tables use different indexes and OIDs.

Contributions should include a model, firmware, Zabbix version and a sanitized capability report. Keep credentials, raw walks, addresses, device serials, real interface labels, configuration exports and proprietary MIB files out of issues and commits.

This is an independent community project. Fortinet and Zabbix are trademarks of their respective owners.
