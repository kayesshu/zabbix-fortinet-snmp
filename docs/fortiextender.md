# FortiExtender by SNMP · 0.1.0 pilot

This single template targets a directly polled FortiExtender 101G on Zabbix 7.4. Test the device first. Firmware and the allowed SNMP view determine whether the vendor tables work. The public [FORTINET-FORTIEXTENDER-MIB](https://github.com/librenms/librenms/blob/090611f6c1add1d14bef94d7ad1eeac9e6ee9288/mibs/fortinet/FORTINET-FORTIEXTENDER-MIB) is dated April 2020 and has no explicit 101G model entry. Physical device validation is pending.

## 1. Check the SNMP view

Use the Zabbix server with Python 3 and the Net-SNMP client utilities installed. Configure a read-only account restricted to the poller. Set FEX to the device's management address. Run from the repository root.

```bash
read -r -p 'FortiExtender address: ' FEX
python3 tools/probe_fortiextender.py "$FEX" --version 2c --ask-community | tee fortiextender-report.json
```

The [probe](../tools/probe_fortiextender.py) also runs as a standalone file. Omit `tools/` when using a direct download. SNMPv2c sends the community unencrypted. Use a protected management network. For configured SNMPv3 authPriv use `--version 3 --ask-v3` (SHA-256 and AES-256) or add `--priv AES128` for AES-128. A protected Net-SNMP profile can replace the prompt flags. SNMPv1 is diagnostic only.

- The probe starts with sysUpTime and sysObjectID. An unrecognized enterprise branch stops vendor checks. A timeout alone cannot identify its cause.
- `model101G` checks for 101G or FXE11G in the model or image. It is a hint. `coreCandidate` requires readable uptime and at least one complete row in each interface group, with Counter64 traffic. It does not certify cellular metrics.
- Each column reports status, number of rows and wire types. Compare complete and partial counts. Inspect modem, radio and usage independently. A returned string can still contain an unavailable reading. Check `measurementFormats` as well.
- The report includes the numeric product OID and parsed firmware. Review it before sharing. Leave addresses, phone numbers, subscriber identifiers, serials, raw SNMP output and credentials out of public issues.
- If you have the matching firmware MIBs, optionally check the 30 selected vendor objects locally. Keep vendor files outside the repository. Add the same `--mibs` option to a live check to skip mismatched symbols.

```bash
python3 tools/probe_fortiextender.py --mib-only --mibs FORTINET-CORE-MIB.mib FORTINET-FORTIEXTENDER-MIB.mib
```

## 2. Pilot one host

When the core checks pass, import [fortiextender.yaml](../templates/fortiextender.yaml) with **Delete missing** off. Use one test host with the same SNMP interface settings as the probe. Start with max repetitions 5 and keep pilot notifications out of production actions. Link **FortiExtender by SNMP** once. No external scripts or MIB files are needed for polling.

Eight scheduled SNMP items feed four discovery rules and one dashboard with four pages. Each walk can use multiple packets.

| Collection | Interval | Expected values |
|---|---|---|
| Agent uptime and vendor system data | 1 min | sysUpTime, CPU and memory as reported, uptime text |
| Interface state, traffic and quality | 1 min | Administrative and operational state, 64-bit counters converted to bits/s, link speed, errors and discards per second |
| Modem | 1 min | Connection state, reconnect count, temperature text, RSSI and RSRP in dBm, RSRQ and SINR in dB |
| Object ID and inventory | 1 hour | Type, Name, Vendor, Model, Serial number A, OS and OS (Full details) |

Set the host's **Inventory → Automatic** only after checking for existing values and competing mappings. Run **Execute now** on `fex.objectid` and `fex.inventory.walk` to refresh early. The template stores device identity including the serial in Zabbix. Restrict access accordingly.

Only available fields populate. Unrecognized radio values are discarded. Usage and additional radio fields are probe-only until their units and indexes are verified. No signal or CPU thresholds are assumed. The modem discovery count uses modem labels. The probe's complete modem count also requires connection state.

## 3. Verify and roll back

Allow at least two polling cycles after discovery. Compare `fex.*.rows` with the report and inspect actual rates and signed signal readings in Latest data. Cross-check against the device at the same time. Zero unsupported items alone does not establish coverage. Check the dashboard and server log. For MySQL or MariaDB with SQL history, run this read-only check after five minutes.

```bash
mysql --table --database=zabbix < tools/verify-fortiextender.sql
```

Expect 8 direct checks, 4 discovery rules and zero unsupported items. Counts of discovered items depend on the device. Check for stale values or missing modem samples. Only set `{$FEX.MODEM.MIN}` to 1 after confirming a persistent modem row. Interface minima default to 1. Enable link-down alerts per required interface using a contextual override such as `{$FEX.LINK.ALERT:"port1"}` set to 1. Keep the existing monitoring active until acceptance. Disable the separate pilot host to stop testing without deleting history.

## Lab evidence

Zabbix 7.4.14 imported and reimported the YAML alongside FortiSwitch and FortiGate. With accelerated polling, synthetic SNMPv2c hosts with five interfaces each produced 59 discovered items with two modems and 45 without vendor data. Both had zero unsupported items. Tests covered signed and fractional radio readings, unavailable SINR, traffic rates and automatic inventory using an FXE11G 7.6.5 build 520 image string. The simulator uses a synthetic model OID. These results establish the processing behavior only.
