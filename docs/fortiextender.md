# FortiExtender by SNMP · 1.0.1

This single template targets a directly polled FortiExtender 101G on Zabbix 7.4. Test the device first. Firmware and the allowed SNMP view determine whether the vendor tables work. The public [FORTINET-FORTIEXTENDER-MIB](https://github.com/librenms/librenms/blob/090611f6c1add1d14bef94d7ad1eeac9e6ee9288/mibs/fortinet/FORTINET-FORTIEXTENDER-MIB) is dated April 2020 and has no explicit 101G model entry.

A 101G probe on 7.6.5 build 520 reported product suffix `.121.200.1013`, one modem, one usage row and nine rows in each status and quality column. The SNMPv2c view returned no ifName, ifHighSpeed, high-capacity octets or fnSysSerial. The vendor serial fextInfoSN worked. Probe 0.2.1 confirmed that all nine indexes had ifDescr, ifSpeed, ifInOctets and ifOutOctets. The template selects these automatically. The four missing ifXTable columns are expected on this profile. The 0.2.0 pilot discovered 81 interface items with fresh traffic samples in both directions. The [0.3.0 field check](#101g-field-results) confirmed cellular discovery and automatic inventory after the upgrade.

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

## 2. Deploy on one host

When the core checks pass, import [fortiextender.yaml](../templates/fortiextender.yaml) with **Delete missing** off. Use one test host with the same SNMP interface settings as the probe. Start with max repetitions 5 and keep pilot notifications out of production actions. Link **FortiExtender by SNMP** once. Back up local changes before updating a pilot. Avoid linking older templates with overlapping keys or inventory fields to the same host. No external scripts or MIB files are needed for polling.

### Upgrade from 1.0.0

Version 1.0.1 changes the high-bandwidth trigger prototype and its macros. It leaves SNMP polling, data retention, inventory, graphs and all other alerts unchanged.

1. Export your current template as a backup. Review local edits. This template update applies to every linked FortiExtender host.
2. In **Data collection → Templates → Import**, select `templates/fortiextender.yaml`. Enable **Update existing** for Templates, Discovery rules and Triggers. Keep **Delete missing** off. Skip dashboard updates if you have local dashboard edits. Review the diff, import and leave hosts linked.
3. Check that the template version is `7.4-1.0.1` and that the LTE regex macro is present. The inherited alert expression updates when **Bandwidth discovery** processes its next result. Unchanged discovery data has a one-hour heartbeat. Allow up to an hour plus configuration refresh and a few polls. A restart is unnecessary.
4. Confirm that **High bandwidth on lte1** returns to OK and the **Received** and **Sent** histories still advance. The Speed item can continue to show 1 Kbps. If the warning persists, check the exact interface label, the discovered trigger expression and inherited or host-level macro values.

### LTE utilization policy

A 101G reported a constant 1,000 bits/s on an LTE interface while measured traffic exceeded that rate. The default 90% threshold therefore became 900 bits/s. This value cannot establish radio saturation. The default template now skips the percentage warning for labels matching `(?i)^lte[0-9]+$`, including lte1 and LTE2. It continues to collect speed, RX, TX, link status, packet quality and cellular metrics. Other interfaces retain the previous percentage check.

The optional [read-only LTE report](../tools/fex-lte1.sql) summarizes the past 24 hours of reported speed and the three readings at the latest matching warning within seven days. It uses current readings if there is no such event. Edit the example technical host name and interface label before running `mysql --table zabbix < tools/fex-lte1.sql` on a MySQL 8 or MariaDB installation with SQL history.

To suppress only this warning on another label, set the host macro `{$FEX.UTIL.ALERT:"wan-cellular"}` to `0` using the exact discovered label. Do not exclude the interface from discovery.

If a fixed service limit is known, set exact host macros with capacities in bits/s. For example, a 20 Mbit/s receive and 5 Mbit/s transmit limit would use the following values. Set the capacity values and enable the alert in the same update.

| Host macro | Example |
|---|---:|
| `{$FEX.UTIL.RX.BPS:"lte1"}` | 20000000 |
| `{$FEX.UTIL.TX.BPS:"lte1"}` | 5000000 |
| `{$FEX.UTIL.ALERT:"lte1"}` | 1 |

When either capacity is positive, only directions with a positive capacity are checked. When both are zero, an enabled warning uses the reported nonzero link speed again. Keep the default alert setting on LTE unless a meaningful reference is available. The trigger checks three consecutive samples in either direction against `{$FEX.UTIL.WARN}` (default 90%). A fixed limit measures use of that configured budget. Actual LTE throughput varies.

In a Zabbix 7.4.14 SNMPv2c simulation, the previous version alerted on two LTE labels reporting 1,000 bits/s. Both recovered on the updated rule after rediscovery while a busy Ethernet port remained in warning. The lab confirmed independent RX and TX settings, continued collection, 101 preserved discovered item IDs and zero unsupported items.

### Upgrade from 0.3.0

Follow the 1.0.0 upgrade instructions above. The LTE warning policy changes when upgrading directly from 0.3.0.

### Upgrade from 0.2.0

1. Save the **Info** messages for the four failed walks before importing. Keep private details local. Export any customized template for rollback.
2. Update the existing template in place with **Update existing** and **Create new** enabled. Keep **Delete missing** off and the existing host link intact. This updates all linked pilot hosts. Confirm vendor version `7.4-1.0.1`.
3. On the host, run **Execute now** for `fex.modem.walk` and `fex.usage.walk` to discover the two independent indexes. Trigger the hourly inventory checks listed below for an early refresh. Leave the working interface settings unchanged.
4. Allow 10–15 minutes and run the updated verification SQL. If either index walk still fails, inspect the specific Info message. The probe used one repetition on these two columns. For a controlled test, temporarily set max repetitions to 1 on this pilot interface, repeat the two checks and restore the original value. This setting also affects the working interface walks and can increase traffic. Avoid server-wide changes.

The two former raw items `fex.inventory.walk` and `fex.details.walk` reuse their UUIDs as `fex.inventory.image` and `fex.firmware`. Name, serial and model now use independent GETs. Modem and usage discovery each walk just the label column. Fifteen modem metrics and five usage metrics use individual GETs with their own discovered indexes. This isolates errors to the affected item. A failed index walk can still block its discovery.

### Polling schedule

Thirteen base SNMP items feed five discovery rules and one dashboard with four pages. Each modem adds 15 scheduled checks and each usage row adds 5. Direct item counts include those discovered checks. Each walk can use multiple packets.

| Collection | Interval | Expected values |
|---|---|---|
| Agent uptime and vendor system data | 1 min | sysUpTime, CPU and memory as reported, uptime text |
| Interface state and quality | 1 min | Administrative and operational state, errors and discards per second |
| Traffic | 15 s | 64-bit or 32-bit counter pairs in bits/s and optional link speed |
| Modem and usage index discovery | 5 min | Separate label columns, no hard-coded row numbers |
| Modem | 1 min | Connection state, reconnect count, temperature text, RSSI and RSRP in dBm, RSRQ and SINR in dB |
| Modem details | 2 min | SIM slot, service, band, bandwidth, signal strength, uptime, activation and roaming |
| Data usage | 5 min | Separate usage index, slot, MB, percentage, raw plan value and overage setting |
| Object ID and inventory | 1 hour | Type, Name, Vendor, Model, Serial number A, OS and OS (Full details) |

Set the host's **Inventory → Automatic** only after checking for existing values and competing mappings. Run **Execute now** on `fex.objectid`, `fex.name`, `fex.serial`, `fex.inventory.model` and `fex.inventory.image` to refresh all mapped fields early. The separate `fex.firmware` item stores the vendor version string for comparison. The template stores device identity including the serial in Zabbix. Restrict access accordingly.

Only available fields populate. Unrecognized radio values are discarded. Temperature and signal strength retain their reported scale. Usage MB is a gauge. A value such as 12.5% is stored as 12.5. Modem and usage indexes can differ. No signal or CPU thresholds are assumed. The modem discovery count uses modem labels. The probe's complete modem count also requires connection state.

### Interface fallback and counter limits

Labels use ifName, then ifDescr, then the numeric ifIndex. Discovery joins by index. Traffic uses both high-capacity octet counters when available and otherwise requires both 32-bit counters. Speed uses ifHighSpeed in Mb/s converted to bits/s or ifSpeed directly in bits/s. When no speed is reported the speed item gets no samples. Check the `counter-bits` tag on RX and TX. A device reporting no usable octet pair still collects state, quality and cellular data.

At 1 Gbit/s a 32-bit octet counter wraps in about 34 seconds. The default `{$FEX.TRAFFIC.INTERVAL}` is 15s. Zabbix change-per-second processing can leave gaps on decreases, and more than a full counter range between polls can undercount traffic. Avoid using these rates for billing. If every pair is 64-bit, consider 1m. Set `{$FEX.TRAFFIC.MIN}` to the required number of pairs after confirming coverage. A zero minimum disables the traffic collection alert, while polling continues.

## 3. Verify and roll back

Allow at least two polling cycles after discovery. Compare `fex.*.rows` with the report and inspect actual rates and signed signal readings in Latest data. Cross-check against the device at the same time. Zero unsupported items alone does not establish coverage. Check the dashboard and server log. For MySQL or MariaDB with SQL history, run this read-only check after 10–15 minutes to allow for usage discovery and its next poll.

```bash
mysql --table --database=zabbix < tools/verify-fortiextender.sql
```

Expect 13 base SNMP checks, 5 discovery rules and zero unsupported items. Counts of discovered items depend on the device. Check for stale values or missing modem samples. Only set `{$FEX.MODEM.MIN}` to 1 after confirming a persistent modem row. State and quality minima default to 1. The traffic minimum defaults to 0. Enable link-down alerts per required interface using a contextual override such as `{$FEX.LINK.ALERT:"port1"}` set to 1. Keep the existing monitoring active until acceptance. Disable the separate pilot host to stop testing without deleting history.

### When Latest data shows only base items

This template has 25 base items. Clear the name and tag filters, check pagination and refresh Latest data. The six walks and the System image source item have history disabled. Their blank Last check and Last value columns are expected. For example, current CPU and memory values demonstrate that System status raw walk supplied data. The question marks beside item names open descriptions.

Use the five stored counts to check discovery. If they remain blank, select **Data collection → Hosts → Items** for the test host. Filter by the name `walk`, select the six SNMP items and choose **Execute now** once. Check **Discovery** for this host and review the Info column on items and discovery rules. Allow the next scheduled polls to populate newly discovered items. The usage walk runs every 5 minutes. Rates need two counter samples.

- The SQL check lists the walk, discovery rule and count item states together. A normal state alone does not establish that Zabbix has received data. A NULL last value means no count was stored in the last 15 minutes. A zero is a stored count with no qualifying rows.
- If a walk is unsupported, check its Info message first. If counts are positive but no items appear, check the discovery rule's Info message and filters. Avoid sharing raw walk contents, credentials or device identifiers.
- Inventory type and vendor come from Model object ID. Model, name and serial use their own GETs. System image source supplies both OS fields. If only OS is blank, check whether the image contains a dotted version number. The SQL report checks source freshness without printing inventory values. Check **Inventory → Automatic** if the items have fresh values and inventory remains empty.

### 101G field results

The 0.3.0 pilot on one FortiExtender 101G running 7.6.5 build 520 passed the collection and inventory checks using SNMPv2c. All five discovery rules were normal. Zabbix reported 33 direct SNMP checks, 101 discovered items, zero unsupported items and no missing runtime states. Both the system name and serial number had fresh samples, and all seven mapped inventory fields were populated.

All nine interfaces had recent RX, TX and speed samples. Five reported a speed of zero. The default automatic speed check requires a positive speed. LTE labels are excluded from this alert by default in 1.0.1. Traffic counters continue to update even when the device supplies no usable link capacity. Check the individual interfaces before interpreting utilization.

The five-minute window contained five samples each for RSSI, RSRP, RSRQ and SINR, and two for signal strength, which is polled every two minutes. Both usage items had recent samples. The operator also confirmed dashboard rendering on the 101G deployment. Sample counts cover a single collection window. Trigger recovery was exercised separately in the lab.

### 101G verification checklist

These expectations assume a single modem, a single usage row, all nine interfaces included by the default filter and no lost items retained from earlier discovery. Keep SNMPv2c, max repetitions 5 and the default 15-second traffic interval for this pilot. No additional probe is needed if the device matches this profile.

| Check after 10–15 minutes | Expected |
|---|---|
| Direct SNMP checks / discovery rules | 33 (13 base + 20 discovered) / 5 |
| State / traffic / quality rows | 9 / 9 / 9 |
| Modem / usage rows | 1 / 1 |
| Discovered items | 101 (18 state, 27 traffic, 36 quality, 15 modem, 5 usage) |
| Unsupported / missing runtime state | 0 / 0 |
| RX and TX | 32-bit counters, 9 fresh interfaces per direction in 5 minutes |
| Link speed | 9 fresh samples by interface. Review zero or maximum gauge values before using percentage alerts. |
| Automatic inventory | 7 linked fields. Check all seven populated flags after the first hourly inventory poll or execute the five inventory sources manually. |

Compare a busy port's rates and modem readings with the device. Check the System, Cellular, Bandwidth and Errors and discards dashboard pages for populated widgets. Review the server log for recurring timeouts. To check a link trigger, use an isolated test port with link alerts enabled and an administratively up interface. The four-minute window must contain at least three operationally down and three administratively up samples, with no contrary readings and both metrics fresh. Verify that the problem clears when the link comes back up. Leave production links undisturbed.

If all nine interfaces and the modem are expected to persist, set the host overrides `{$FEX.STATE.MIN}`, `{$FEX.TRAFFIC.MIN}` and `{$FEX.QUALITY.MIN}` to 9 and `{$FEX.MODEM.MIN}` to 1 after verification. Lower the minimums for transient interfaces. Keep per-link alerts limited to links expected to stay up.

## Lab evidence

Zabbix 7.4.14 imported the stable YAML twice over the 0.3.0 installation. The existing item keys and IDs remained unchanged. In a separate SNMPv2c simulation with accelerated polling, an expected link went down, bandwidth crossed the utilization threshold, and error and discard rates exceeded their thresholds on separate test interfaces. All four alerts opened and recovered after normal readings resumed. The physical device was left undisturbed.

Zabbix 7.4.14 accepted fresh import, reimport and upgrade from 0.2.0. With accelerated polling on synthetic SNMPv2c data, the server produced 101 discovered items, zero unsupported checks, seven inventory fields and fresh modem, data usage and traffic readings. The modem and usage rows had different indexes.

A second test deliberately returned SNMP genError on wide vendor polling by rejecting bulk requests for the inventory scalars and non-label cellular columns. The old template produced 81 discovered items and the same 13 unsupported keys as the field report. The 0.3.0 upgrade against that same simulation restored all 20 cellular and usage items and preserved all 81 interface item IDs. This tests one possible failure mode. The device's own error text is needed to diagnose the original failure.
