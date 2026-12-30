# FortiAnalyzer and FortiManager VM monitoring

FortiAnalyzer 1.0.0 is stable. [FortiManager 0.1.1](fortimanager.md) is a separate pilot on [main](https://github.com/kayesshu/zabbix-fortinet-snmp/tree/main). Each template includes triggers, discovery rules, graphs, a dashboard and inventory links for Zabbix 7.4.

| Product | VM sysObjectID | Template | Direct SNMP items | Discovery rules | Dashboard pages |
|---|---|---|---:|---:|---:|
| FortiAnalyzer | 1.3.6.1.4.1.12356.103.3.64 | [fortianalyzer.yaml](../templates/fortianalyzer.yaml) | 19 | 6 | 5 |
| FortiManager | 1.3.6.1.4.1.12356.103.1.64 | [fortimanager.yaml](https://github.com/kayesshu/zabbix-fortinet-snmp/blob/main/templates/fortimanager.yaml) | 16 | 5 | 4 |

An SNMP item can require several packets. These counts describe the Zabbix configuration. Actual traffic depends on the number of rows, response size, retries and polling intervals.

## FortiAnalyzer 1.0.0

The operator verified direct SNMPv2c polling of a FortiAnalyzer VM running 7.4.10 build 2778 on Zabbix 7.4.14. All 210 discovered items had recent samples, all seven inventory fields populated and the migrated host had zero unsupported checks. The five dashboard pages are System, Logging, ADOMs and log sources, Bandwidth, and Errors and discards.

| Discovery | Observed rows | Items per row | Total |
|---|---:|---:|---:|
| Interface state | 12 | 2 | 24 |
| Traffic and speed | 12 | 3 | 36 |
| Errors and discards | 12 | 4 | 48 |
| ADOMs | 18 | 5 | 90 |
| Log sources | 4 | 3 | 12 |
| Forwarding targets | 0 | 1 | 0 |

An empty forwarding widget is expected without forwarding targets. Active forwarding was tested with synthetic data. Counts vary with configuration and SNMP access.

### Upgrade from a FortiAnalyzer pilot

Export the existing template. Keep the host linked and **Delete missing** off. Enable **Update existing** for Templates. When coming from 0.1.0, also enable it for Template dashboards to get wider uptime and firmware tiles and updated number formatting. Version 0.1.1 already includes those changes. From 0.1.1 you can skip dashboard updates to preserve page IDs and local edits. The lab upgrade retained all 210 discovered item IDs. Updating dashboards recreated page IDs.

## Inventory ownership

Import the template before linking it. Edit the example technical host names in [check-forti-vm-inventory.sql](../tools/check-forti-vm-inventory.sql), then run `mysql --table zabbix < tools/check-forti-vm-inventory.sql`. The report checks all seven fields, including mappings held by disabled items.

For a conflict, test on a separate host first. When ready to migrate, export the original configuration. For host-owned items, clear the inventory mapping in the item settings. For inherited mappings, review the owning template and its other hosts before making any change. **Unlink** retains items and their inventory mappings. **Unlink and clear** removes inherited objects and can cost you their history. Avoid changing a shared template to fix a single host. Recheck all mappings before linking and review legacy triggers, discovery rules and items separately.

## Check the VMs first

Run the [standalone probe](../tools/probe_forti_vm.py) from the polling server with Python 3 and the Net-SNMP client utilities installed. Use a read-only account restricted to the poller. Commands below assume the repository or pilot ZIP root. Use your actual management addresses at the prompts.

```bash
python3 tools/probe_forti_vm.py --probe-version
read -rp 'FortiAnalyzer address: ' FAZ
read -rp 'FortiManager address: ' FMG
python3 tools/probe_forti_vm.py "$FAZ" --product faz --version 2c --ask-community | tee faz.json
python3 tools/probe_forti_vm.py "$FMG" --product fmg --version 2c --ask-community | tee fmg.json
```

For SNMPv3 authPriv replace `--version 2c --ask-community` with `--version 3 --ask-v3`. The prompt uses SHA-256 and AES-256. Use `--priv AES128` for AES-128. The Net-SNMP build must support the selected protocols. Omit the prompt option to use a protected Net-SNMP profile. SNMPv1 is available for diagnostics only. Use v2c or v3 for the templates.

The probe checks uptime and sysObjectID first and stops before vendor queries if the requested VM model cannot be confirmed. Use `--identity-only` for just these GETs. The template itself alerts on an unexpected model and continues polling. Always check identity before linking.

The report includes the recognized model OID, parsed firmware and build if readable, response classifications and row counts. It omits target addresses, credentials, serials, system names, ADOM names and managed device labels. Review reports before sharing. Zabbix itself stores inventory and discovery labels, so restrict access to host data and event notifications.

- Confirm `coreCandidate` and inspect `rangeChecks`. Both previously probed VMs answered the CPU, used and total memory, used and total disk, and firmware GETs. Those responses establish the baseline only.
- Check `interfaceCandidate`, `trafficCandidate` and the counter widths. For vendor tables, `complete` counts rows with every requested column, `partial` counts incomplete rows and `usable` counts indices with at least one numeric metric. Compare these with the Zabbix row counts before enabling alerts.
- Investigate timeouts separately from empty or inaccessible features. A successful core check can coexist with missing optional data. If a VM offers only some columns, the corresponding discovered items may lack samples. Compare the SNMP view with the enabled features and the appliance UI.

## Install on test hosts

1. Export current host and template configurations. Leave production monitoring in place. Create a separate pilot host per VM and keep pilot notifications out of production actions. Parallel polling adds temporary load.
2. In **Data collection → Templates → Import**, select the corresponding YAML. Keep **Delete missing** off. Use one matching VM template per test host. The keys start with `fazvm.` or `fmgvm.`. Other templates can already own inventory fields even when their keys differ.
3. Configure the host SNMP interface for the same version and credentials as the probe. Start with max repetitions 5. Poll the VM directly. Select **Inventory → Automatic** to allow Type, Name, Vendor, Model, Serial number A, OS and OS (Full details) to refresh. Serial requires access to `fnSysSerial.0`.
4. Allow two polling cycles for rates, 15–30 minutes for optional features and up to an hour for inventory. To refresh early, use **Execute now** on the SNMP source items for model OID, name, firmware and serial. Raw walks have history disabled. Inspect dependent values.
5. Check **Monitoring → Latest data**, the host dashboard and the server log. For MySQL or MariaDB with SQL history, run the [read-only report](../tools/verify-forti-vm.sql) on the database host.

```bash
mysql --table zabbix < tools/verify-forti-vm.sql
```

Expect one template and one active host per product if both templates are linked once. Look for zero unsupported items and zero missing runtime states after collection starts. A zero row count means the walk yielded no usable entries. NULL means no row count arrived within 15 minutes. Check sample counts for core values, per-metric coverage, and all seven inventory flags where available. SQL output includes Zabbix host names. Redact those before sharing.

## What to compare with the appliance

**Both VMs** collect system uptime from the SNMP agent, CPU in percent, memory in KB including swap, disk in MB, firmware, interface state, bandwidth, errors and discards. Memory and disk percentages use fresh used and capacity samples. Zero capacity or a ratio outside 0–100% produces no percentage sample. Missing percentages raise a warning after ten minutes. Optional counts cover ADOMs, devices and VDOMs, plus HA mode. Virtual interfaces do not require Ethernet duplex support.

**FortiAnalyzer** compares received and indexed logs per second, indexing lag in seconds, today's and yesterday's log volume and the weekly daily average in GiB. High-resolution rates and GiB values use hundredths. `fmSysLogRateHr` is the high-resolution receive rate. The ADOM table includes the last minute's log rate, retention settings in days and archive and analytics space percentages in tenths. Source metrics include hourly and daily average rates and archive space. Forwarding rates require configured targets.

**FortiManager** compares ADOM FortiGate and policy package counts with the GUI. Check each managed device's connection, configuration sync, database state and workflow status. Connection and sync alarms default to off. After checking decommissioned and intentionally disconnected devices, set `{$FMGVM.DEVICE.CONNECTION.ALERT}` or `{$FMGVM.DEVICE.SYNC.ALERT}` to 1 to alert on three consecutive disconnected or out-of-sync readings, respectively.

System metrics and interface state and quality poll every minute. Vendor tables poll every five minutes. FortiAnalyzer log rates poll every minute and volume every 15 minutes. The default CPU, memory and disk warnings are 90%. The FortiAnalyzer indexing lag warning defaults to 300 seconds over three samples.

Use host macros with the matching FAZVM or FMGVM prefix. For example, set `{$FAZVM.LINK.ALERT:"port1"}` to 1 to require that link. Set STATE.MIN, TRAFFIC.MIN and QUALITY.MIN only after confirming expected row counts. Interface labels prefer ifName, then ifDescr, then index. Traffic requires matching pairs of 64-bit counters or falls back to 32-bit pairs. The default interval is 15 seconds. Consider 1 minute if every pair is 64-bit. A 32-bit counter can wrap in about 34 seconds at 1 Gbit/s or 3.4 seconds at 10 Gbit/s. Polling gaps and wraps can understate rates.

## MIB sources and verification

The selected OIDs, syntax and read access are checked against the pinned [CORE](https://github.com/librenms/librenms/blob/d1de34b47716bb8b99ec95cbfe6701760dc53cf7/mibs/fortinet/FORTINET-CORE-MIB) and [shared FortiManager and FortiAnalyzer MIB](https://github.com/librenms/librenms/blob/d1de34b47716bb8b99ec95cbfe6701760dc53cf7/mibs/fortinet/FORTINET-FORTIMANAGER-FORTIANALYZER-MIB). These public revisions date from 2024 and 2022. Check the files from the actual firmware when available.

```bash
python3 tools/probe_forti_vm.py --mib-only --mibs FORTINET-CORE-MIB.mib FORTINET-FORTIMANAGER-FORTIANALYZER-MIB.mib
```

The offline check covers 36 selected objects. Add the same `--mibs` argument to a live probe to skip mismatched objects. The check cannot establish support on a particular SNMP view or change the YAML.

In the Zabbix 7.4.14 lab, both templates imported twice alongside FortiSwitch, FortiGate and FortiExtender. With accelerated polling, synthetic SNMPv2c profiles with five interfaces produced 62 discovered items on FortiAnalyzer and 57 on FortiManager. Profiles without optional vendor tables produced 45 each. All four had zero unsupported items. The full profiles populated seven inventory fields. The reduced profiles lacked a serial and populated six. Test values confirmed 25% memory, 60% disk, 123.45 logs/s and 32.1% ADOM space usage. A simulated sync fault raised and cleared the opt-in alert. The SQL report ran against a MariaDB 11.8 fixture populated from lab results.

Before replacing production templates, compare actual VM readings, confirm dashboards and inventory, review missing optional samples and check for recurring errors across normal operating periods. To stop the trial, disable the pilot hosts and leave existing hosts unchanged.
