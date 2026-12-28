# FortiExtender by SNMP · 0.2.0 pilot

This single template targets a directly polled FortiExtender 101G on Zabbix 7.4. Test the device first. Firmware and the allowed SNMP view determine whether the vendor tables work. The public [FORTINET-FORTIEXTENDER-MIB](https://github.com/librenms/librenms/blob/090611f6c1add1d14bef94d7ad1eeac9e6ee9288/mibs/fortinet/FORTINET-FORTIEXTENDER-MIB) is dated April 2020 and has no explicit 101G model entry.

A 101G probe on 7.6.5 build 520 reported product suffix `.121.200.1013`, one modem, one usage row and nine rows in each status and quality column. The SNMPv2c view returned no ifName, ifHighSpeed, high-capacity octets or fnSysSerial. The vendor serial fextInfoSN worked. Probe 0.2.1 confirmed that all nine indexes had ifDescr, ifSpeed, ifInOctets and ifOutOctets. The template selects these automatically. The four missing ifXTable columns are expected on this profile. These results confirm SNMP coverage. Collection on the physical host in Zabbix still needs verification.

## 1. Check the SNMP view

Use the Zabbix server with Python 3 and the Net-SNMP client utilities installed. Configure a read-only account restricted to the poller. Set FEX to the device's management address. Run from the repository root or the extracted ZIP directory.

```bash
read -r -p 'FortiExtender address: ' FEX
python3 tools/probe_fortiextender.py "$FEX" --version 2c --ask-community | tee fortiextender-report.json
```

To recheck interface coverage without querying modem, inventory or usage data, use the short form below. Probe 0.2.1 adds `probeVersion` to the report. The `version` field still refers to SNMP. A successful full report without `interfaces` came from the initial probe and cannot establish 32-bit counter support on SNMPv2c.

```bash
python3 tools/probe_fortiextender.py --probe-version
python3 tools/probe_fortiextender.py "$FEX" --version 2c --ask-community --interfaces-only
```

Check `interfaces.counter32` and `interfaces.counter64` for usable inbound/outbound pairs. When both are zero, inspect `columnIssues` for timeouts and missing objects. Availability of error or discard counters alone does not establish traffic coverage.

The [probe](../tools/probe_fortiextender.py) also runs as a standalone file. Omit `tools/` when using a direct download. SNMPv2c sends the community unencrypted. Use a protected management network. For configured SNMPv3 authPriv use `--version 3 --ask-v3` (SHA-256 and AES-256) or add `--priv AES128` for AES-128. A protected Net-SNMP profile can replace the prompt flags. SNMPv1 is diagnostic only.

- The probe starts with sysUpTime and sysObjectID. An unrecognized enterprise branch stops vendor checks. A timeout alone cannot identify its cause.
- `model101G` checks for 101G or FXE11G in the model or image. It is a hint. `coreCandidate` requires a confirmed branch, SNMPv2c or v3, readable uptime and at least one common state and quality index. `trafficCandidate` independently checks for a pair of octet counters of the same width.
- Read `interfaces` for usable row counts. `stateLabels` gives the number using each label source. `counter64` and `counter32` count nonoverlapping pairs. Missing link speed still allows RX and TX measurements. For the labels and speed groups, either source suffices. For other groups, a complete row needs every column.
- Each column reports status, number of rows and wire types. Compare complete and partial counts. Inspect modem, radio and usage independently. A returned string can still contain an unavailable reading. Check `measurementFormats` as well.
- The report includes the numeric product OID and parsed firmware. Review it before sharing. Leave addresses, phone numbers, subscriber identifiers, serials, raw SNMP output and credentials out of public issues.
- If you have the matching firmware MIBs, optionally check the 30 selected vendor objects locally. Keep vendor files outside the repository. Add the same `--mibs` option to a live check to skip mismatched symbols.

```bash
python3 tools/probe_fortiextender.py --mib-only --mibs FORTINET-CORE-MIB.mib FORTINET-FORTIEXTENDER-MIB.mib
```

## 2. Pilot one host

When the core checks pass, import [fortiextender.yaml](../templates/fortiextender.yaml) with **Delete missing** off. Use one test host with the same SNMP interface settings as the probe. Start with max repetitions 5 and keep pilot notifications out of production actions. Link **FortiExtender by SNMP** once. For an existing 0.1.0 pilot, back up changes, enable **Create new** and **Update existing**, then verify the traffic interval and minimum macros. Avoid linking older templates with overlapping keys or inventory fields to the same host. No external scripts or MIB files are needed for polling.

Ten scheduled SNMP items feed five discovery rules and one dashboard with four pages. Each walk can use multiple packets.

| Collection | Interval | Expected values |
|---|---|---|
| Agent uptime and vendor system data | 1 min | sysUpTime, CPU and memory as reported, uptime text |
| Interface state and quality | 1 min | Administrative and operational state, errors and discards per second |
| Traffic | 15 s | 64-bit or 32-bit counter pairs in bits/s and optional link speed |
| Modem | 1 min | Connection state, reconnect count, temperature text, RSSI and RSRP in dBm, RSRQ and SINR in dB |
| Modem details | 2 min | SIM slot, service, band, bandwidth, signal strength, uptime, activation and roaming |
| Data usage | 5 min | Separate usage index, slot, MB, percentage, raw plan value and overage setting |
| Object ID and inventory | 1 hour | Type, Name, Vendor, Model, Serial number A, OS and OS (Full details) |

Set the host's **Inventory → Automatic** only after checking for existing values and competing mappings. Run **Execute now** on `fex.objectid` and `fex.inventory.walk` to refresh early. The template stores device identity including the serial in Zabbix. Restrict access accordingly.

Only available fields populate. Unrecognized radio values are discarded. Temperature and signal strength retain their reported scale. Usage MB is a gauge. A value such as 12.5% is stored as 12.5. Modem and usage indexes can differ. No signal or CPU thresholds are assumed. The modem discovery count uses modem labels. The probe's complete modem count also requires connection state.

### Interface fallback and counter limits

Labels use ifName, then ifDescr, then the numeric ifIndex. Discovery joins by index. Traffic uses both high-capacity octet counters when available and otherwise requires both 32-bit counters. Speed uses ifHighSpeed in Mb/s converted to bits/s or ifSpeed directly in bits/s. When no speed is reported the speed item gets no samples. Check the `counter-bits` tag on RX and TX. A device reporting no usable octet pair still collects state, quality and cellular data.

At 1 Gbit/s a 32-bit octet counter wraps in about 34 seconds. The default `{$FEX.TRAFFIC.INTERVAL}` is 15s. Zabbix change-per-second processing can leave gaps on decreases, and more than a full counter range between polls can undercount traffic. Avoid using these rates for billing. If every pair is 64-bit, consider 1m. Set `{$FEX.TRAFFIC.MIN}` to the required number of pairs after confirming coverage. A zero minimum disables the traffic collection alert, while polling continues.

## 3. Verify and roll back

Allow at least two polling cycles after discovery. Compare `fex.*.rows` with the report and inspect actual rates and signed signal readings in Latest data. Cross-check against the device at the same time. Zero unsupported items alone does not establish coverage. Check the dashboard and server log. For MySQL or MariaDB with SQL history, run this read-only check after 10–15 minutes to allow for usage discovery and its next poll.

```bash
mysql --table --database=zabbix < tools/verify-fortiextender.sql
```

Expect 10 direct checks, 5 discovery rules and zero unsupported items. Counts of discovered items depend on the device. Check for stale values or missing modem samples. Only set `{$FEX.MODEM.MIN}` to 1 after confirming a persistent modem row. State and quality minima default to 1. The traffic minimum defaults to 0. Enable link-down alerts per required interface using a contextual override such as `{$FEX.LINK.ALERT:"port1"}` set to 1. Keep the existing monitoring active until acceptance. Disable the separate pilot host to stop testing without deleting history.

### When Latest data shows only base items

This template has 25 base items. Clear the name and tag filters, check pagination and refresh Latest data. The eight raw walks have history disabled. Their blank Last check and Last value columns are expected. For example, current CPU and memory values demonstrate that System status raw walk supplied data. The question marks beside item names open descriptions.

Use the five stored counts to check discovery. If they remain blank, select **Data collection → Hosts → Items** for the test host. Filter by the name `raw walk`, select the eight SNMP items and choose **Execute now** once. Check **Discovery** for this host and review the Info column on items and discovery rules. Allow the next scheduled polls to populate newly discovered items. The usage walk runs every 5 minutes. Rates need two counter samples.

- The SQL check lists the walk, discovery rule and count item states together. A normal state alone does not establish that Zabbix has received data. A NULL last value means no count was stored in the last 15 minutes. A zero is a stored count with no qualifying rows.
- If a walk is unsupported, check its Info message first. If counts are positive but no items appear, check the discovery rule's Info message and filters. Avoid sharing raw walk contents, credentials or device identifiers.
- Inventory type and vendor come from Model object ID. The other five fields come from Platform inventory raw walk, which runs hourly. The SQL report checks both sources without printing values. Check **Inventory → Automatic** if the items have fresh values and inventory remains empty.

### 101G verification checklist

These expectations assume a single modem, a single usage row, all nine interfaces included by the default filter and no lost items retained from earlier discovery. Keep SNMPv2c, max repetitions 5 and the default 15-second traffic interval for this pilot. No additional probe is needed if the device matches this profile.

| Check after 10–15 minutes | Expected |
|---|---|
| Direct SNMP checks / discovery rules | 10 / 5 |
| State / traffic / quality rows | 9 / 9 / 9 |
| Modem / usage rows | 1 / 1 |
| Discovered items | 101 (18 state, 27 traffic, 36 quality, 15 modem, 5 usage) |
| Unsupported / missing runtime state | 0 / 0 |
| RX and TX | 32-bit counters, 9 fresh interfaces per direction in 5 minutes |
| Link speed | 9 fresh samples by interface. Review zero or maximum gauge values before using percentage alerts. |
| Automatic inventory | 7 linked fields. Check all seven populated flags after the first hourly inventory poll or execute both inventory checks manually. |

Compare a busy port's rates and modem readings with the device. Inspect the dashboard and server log. If all nine interfaces and the modem are expected to persist, set the host overrides `{$FEX.STATE.MIN}`, `{$FEX.TRAFFIC.MIN}` and `{$FEX.QUALITY.MIN}` to 9 and `{$FEX.MODEM.MIN}` to 1 after verification. Lower the minimums for transient interfaces. Keep per-link alerts limited to links expected to stay up.

## Lab evidence

Zabbix 7.4.14 accepted fresh import, reimport and upgrade from 0.1.0. Accelerated SNMPv2c polling produced the following results with synthetic data. The 32-bit case matches the 101G column coverage with synthetic addresses, labels and measurements. The no-traffic case tests an additional fallback when no octet counters are available.

| Test profile | State | Quality | Traffic | Modems | Usage rows | Discovered items | Unsupported |
|---|---:|---:|---:|---:|---:|---:|---:|
| 64-bit, two modems | 5 | 5 | 5 | 2 | 1 | 80 | 0 |
| 64-bit, no vendor data | 5 | 5 | 5 | 0 | 0 | 45 | 0 |
| 32-bit, no ifName or CORE serial | 9 | 9 | 9 | 1 | 1 | 101 | 0 |
| No octet counters or vendor data | 9 | 9 | 0 | 0 | 0 | 54 | 0 |

Tests checked signed radio readings, 12.5% usage, rates in both directions, link speed scaling, index fallback and automatic inventory using an FXE11G 7.6.5 build 520 image string. Verify the imported template on the physical device before retiring existing checks.
