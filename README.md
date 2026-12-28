# Fortinet SNMP monitoring for Zabbix 7.4

- **FortiSwitch** · [Stable 1.0.0 downloads](#downloads)
- **FortiGate standalone** · [0.3.0 pilot YAML](https://raw.githubusercontent.com/kayesshu/zabbix-fortinet-snmp/main/templates/fortigate.yaml) · [Installation and SD-WAN guide](docs/fortigate.md) · [Automatic inventory](docs/fortigate.md#automatic-host-inventory) · [Legacy comparison](docs/fortigate-comparison.md) · [Capability probe](tools/probe_fortigate.py)

## FortiSwitch by SNMP

**1.0.0 · Stable** · [Deployment guide](docs/deploy.md) · [MIB reference](docs/mibs.md) · [Test results](docs/testing.md)

Monitor a directly reachable FortiSwitch with native Zabbix SNMP checks. Import one YAML file and link **FortiSwitch by SNMP** once. It contains every trigger, discovery rule, graph and dashboard. [Upgrading from 0.2.0?](docs/deploy.md#upgrade-from-020) · [Upgrading from 0.1.0?](docs/deploy.md#upgrade-from-010)

## Downloads

| Version | Zabbix import | Repository with tools and docs |
|---|---|---|
| Latest on `main` | [fortiswitch.yaml](https://raw.githubusercontent.com/kayesshu/zabbix-fortinet-snmp/main/templates/fortiswitch.yaml) | [Download ZIP](https://github.com/kayesshu/zabbix-fortinet-snmp/archive/refs/heads/main.zip) |
| [v1.0.0 stable](https://github.com/kayesshu/zabbix-fortinet-snmp/releases/tag/v1.0.0) | [fortiswitch.yaml](https://github.com/kayesshu/zabbix-fortinet-snmp/releases/download/v1.0.0/fortiswitch.yaml) | [Download ZIP](https://github.com/kayesshu/zabbix-fortinet-snmp/releases/download/v1.0.0/zabbix-fortinet-snmp-1.0.0.zip) |

The `main` links follow new commits. The versioned links stay on that release. Import only `templates/fortiswitch.yaml` into Zabbix.

If the YAML opens as text, save it as `fortiswitch.yaml` or download the current file from a terminal.

```sh
curl -fL -o fortiswitch.yaml https://raw.githubusercontent.com/kayesshu/zabbix-fortinet-snmp/main/templates/fortiswitch.yaml
```

## Coverage

The template includes 26 fixed items, 13 fixed triggers, 11 discovery rules, 10 trigger prototypes, two fixed graphs and a three-page dashboard. Zabbix creates per-interface triggers from prototypes during discovery. Link-down alerts are opt-in per interface.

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

## First installation

1. Configure a read-only SNMP view restricted to the polling server. Use SNMPv3 authPriv where available. SNMPv2c works for a controlled pilot.
2. Run the optional [capability check](docs/deploy.md#check-the-switch) from the polling server. It outputs counts and statuses without hostnames, interface names, raw values or credentials.
3. In **Data collection → Templates → Import**, select [fortiswitch.yaml](templates/fortiswitch.yaml), review the diff and leave **Delete missing** off.
4. Link only **FortiSwitch by SNMP** to one host with an SNMP interface. Check **Monitoring → Latest data** for `fsw.` and compare the three complete row counts to the probe.
5. Verify the dashboard, rates and alerts. Check discovered optional rows against actual capabilities. Follow the [acceptance checklist](docs/deploy.md#acceptance-and-rollback) before retiring existing checks.

The YAML uses numeric OIDs. Production polling requires no Python, shell scripts, local MIB installation or external checks. The optional helper and simulator run separately.

## Validation status

Targeting FortiSwitchOS 7.x. Imported, reimported, linked and exercised against **Zabbix 7.4.14** and a loopback SNMPv2c simulator. The single template passed operator acceptance on three physical switches using SNMPv2c. See [test details](docs/testing.md) for what was measured. Exact firmware, model and SNMP views affect availability. Direct polling of the switch is required. FortiGate controller tables use different indexes and OIDs.

The 1.0.0 release covers FortiSwitch. The FortiGate pilot is available separately on main. Contributions should include a model, firmware, Zabbix version and a sanitized capability report. Keep credentials, raw walks, addresses, device serials, real interface labels, configuration exports and proprietary MIB files out of issues and commits.

This is an independent community project. Fortinet and Zabbix are trademarks of their respective owners.
