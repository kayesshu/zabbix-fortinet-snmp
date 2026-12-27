# FortiSwitch by SNMP for Zabbix 7.4

**0.1.0 · Community preview** · [Download YAML](https://raw.githubusercontent.com/kayesshu/zabbix-fortinet-snmp/main/templates/fortiswitch.yaml) · [Deployment guide](docs/deploy.md) · [MIB reference](docs/mibs.md) · [Test results](docs/testing.md)

Monitor a directly reachable FortiSwitch with native Zabbix SNMP checks. One YAML file installs seven independent templates. Start with **FortiSwitch by SNMP** and link optional templates only for tables your switch actually returns.

The core collects CPU, memory, uptime, firmware, model object ID, port states, 64-bit bandwidth, speed, errors and discards. It includes a three-page host dashboard, per-interface graphs, value maps, inventory checks and thresholds. Link-down alerts are opt-in per interface.

| Template | Probe group | What it adds |
|---|---|---|
| FortiSwitch by SNMP | `coreCandidate` | System health, state, traffic, quality |
| FortiSwitch PoE ports by SNMP | `poe` | Detection status and persistent faults by PSE group and port |
| FortiSwitch PoE budget by SNMP | `power` | Rated and consumed watts per main PSE group |
| FortiSwitch sensors by SNMP | `sensor` | Sensor state, raw values, temperature and fan speed where available |
| FortiSwitch hardware by SNMP | `hardware` | Fan and power supply operational state |
| FortiSwitch spanning tree by SNMP | `stp` | Common spanning tree port states |
| FortiSwitch VLANs by SNMP | `vlan` | Static VLAN names by VLAN ID |

## First installation

1. Configure a read-only SNMP view restricted to the polling server. Use SNMPv3 authPriv where available. SNMPv2c works for a controlled pilot.
2. Run the optional [capability check](docs/deploy.md#check-the-switch) from the polling server. It outputs counts and statuses without hostnames, interface names, raw values or credentials.
3. In **Data collection → Templates → Import**, select [fortiswitch.yaml](templates/fortiswitch.yaml), review the diff and leave **Delete missing** off.
4. Link only **FortiSwitch by SNMP** to one host with an SNMP interface. Check **Monitoring → Latest data** for `fsw.` and compare the three complete row counts to the probe.
5. Verify the dashboard, rates and alerts. Add one supported module at a time. Follow the [acceptance checklist](docs/deploy.md#acceptance-and-rollback) before retiring existing checks.

The YAML uses numeric OIDs. Production polling requires no Python, shell scripts, local MIB installation or external checks. The optional helper and simulator run separately.

## Validation status

Targeting FortiSwitchOS 7.x. Imported, reimported, linked and exercised against **Zabbix 7.4.14** and a loopback SNMPv2c simulator. Physical switch acceptance remains open. See [test details](docs/testing.md) for what was measured. Exact firmware, model and SNMP views affect availability. Direct polling of the switch is required. FortiGate controller tables use different indexes and OIDs.

Only FortiSwitch is covered in this release. Contributions should include a model, firmware, Zabbix version and a sanitized capability report. Keep credentials, raw walks, addresses, device serials, real interface labels, configuration exports and proprietary MIB files out of issues and commits.

This is an independent community project. Fortinet and Zabbix are trademarks of their respective owners.
