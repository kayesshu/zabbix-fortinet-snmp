# FortiGate standalone by SNMP for Zabbix 7.4

**1.0.0 · Stable** · [Release notes](releases/fortigate-1.0.0.md) · [Coverage and migration from mbdraks](fortigate-comparison.md) · [Download template](https://raw.githubusercontent.com/kayesshu/zabbix-fortinet-snmp/main/templates/fortigate.yaml) · [Capability probe](../tools/probe_fortigate.py) · [Read-only verification SQL](../tools/verify-fortigate.sql)

One independent template for a directly polled standalone FortiGate with native SNMPv2c or SNMPv3. The verified deployment uses the FG-90G on FortiOS 7.6.9 with SD-WAN enabled and multi-VDOM mode disabled. The template requires Counter64 support. SNMPv1 is available only in the diagnostic probe. No external scripts or local MIB files are needed for Zabbix polling.

## Upgrade from 0.3.0

The vendor version and description are the only YAML changes. The same template UUID, item keys and discovery rules keep the current host links and polling configuration. To display the release version, back up your template, import the 1.0.0 YAML with **Update existing** enabled and **Delete missing** off, and review the diff. No relinking is needed.

## Installation

1. Confirm `coreCandidate` and inspect the probe groups below. Prefer SNMPv3 authPriv for production. A restricted management path with v2c can validate the pilot. Use the same version, view, port and polling source that passed the probe.
2. In **Data collection → Templates → Import**, select `fortigate.yaml`. Check the preview for one entry named **FortiGate standalone by SNMP** and leave **Delete missing** off. The built-in **FortiGate by SNMP** must remain separate. On a first import, stop if the preview updates an unrelated template.
3. Link the new template once to an isolated pilot host with its own SNMP interface. Use max repetitions 5 initially. Keep production monitoring intact and exclude the test host from automatic actions. Running both adds temporary polling load.
4. In **Monitoring → Latest data**, compare the complete row counts to a fresh probe. Check the SD-WAN page against Performance SLA. Allow discovery and at least two subsequent counter readings. Identity runs hourly and contract inventory runs every six hours. For a faster first check, use **Execute now** on the contract walk, allow discovery to finish, then run that walk again to populate the new items.
5. Check the dashboard and alerts over a busy period. Verify that raw sensor readings, interface direction and units agree with the device. Review all alert thresholds. If needed, disable the pilot host. Do not clear the production template or its history during evaluation.

## Automatic host inventory

Since 0.3.0 the template uses the existing hourly identity checks to populate seven host inventory fields. It adds four dependent items without adding scheduled SNMP checks. The host's inventory mode controls whether Zabbix writes the fields. Inventory Name is separate from the Zabbix host name and visible name.

| Zabbix field | Item | Source |
|---|---|---|
| Name | `fgt.name` | SNMP sysName, when present |
| Serial number A | `fgt.serial` | Fortinet fnSysSerial |
| OS (Full details) | `fgt.version` | Original fgSysVersion string, including the build when reported |
| OS | `fgt.inventory.os` | FortiOS and the parsed three-part version |
| Vendor | `fgt.inventory.vendor` | Fortinet for a recognized FortiGate model identifier |
| Type | `fgt.inventory.type` | Firewall for a recognized FortiGate model identifier |
| Model | `fgt.inventory.model` | FortiGate 90G for sysObjectID `1.3.6.1.4.1.12356.101.1.942` or its fgt90g symbol |

### Upgrade from 0.2.0

1. Check all hosts linked to **FortiGate standalone by SNMP**. A template update affects them all. Save any existing values you want to keep. Automatic inventory can replace those seven fields, and another item owning the same field can block linking or import. Leave asset tags, locations, contacts and notes under site control.
2. In **Data collection → Templates → Import**, select the new YAML. Enable **Update existing** and **Create new** for items and leave **Delete missing** off. Review the import preview. Keep the existing template linked.
3. In **Data collection → Hosts**, open the host, select **Inventory → Automatic**, then **Update**. If already automatic, leave it enabled. No server-wide setting or SNMP credential change is needed.
4. After the server picks up the update, run **Execute now** on the four SNMP items below or allow one hourly cycle. The mapped items accept unchanged readings so that inventory can populate even when the device identity stays the same.

| Item to execute | Key | Inventory fields refreshed |
|---|---|---|
| Model object ID | `fgt.objectid` | Vendor, Type, Model |
| Firmware | `fgt.version` | OS, OS (Full details) |
| Serial number | `fgt.serial` | Serial number A |
| Platform and signature inventory raw walk | `fgt.inventory.walk` | Name |

Open **Inventory → Hosts** and select the host. The last result of [verify-fortigate.sql](../tools/verify-fortigate.sql) checks the mode, mapped field count and presence of values without printing serial numbers. Expect `automatic` and seven links. A presence flag alone cannot establish that the current value is fresh. Compare the source items in **Monitoring → Latest data**. Blank input, an unfamiliar version format or an unrecognized model can leave a field unchanged. Only the FG-90G currently has a model name mapping. If you repurpose a host, check for old values. Switching to Manual stops automatic updates across the host.

## Collection and troubleshooting

The template uses 17 scheduled SNMP items (four GETs and 13 walks) and 22 dependent discovery rules. A single walk can take several SNMP requests. Raw walks have no history. The 10 dashboard pages are System, SD-WAN, Bandwidth, Errors and discards, Security, Hardware, Licensing, VPN, Processors and Link capacity.

| Collection | Interval | Details |
|---|---|---|
| SD-WAN | 30s | One row per check and member. Independent state, latency, jitter, loss, 64-bit packet totals, available and used bandwidth, MOS and codec when reported |
| System | 1m | CPU, memory including free and freeable, uptime, reboot reason, active, NPU and IPv6 sessions, setup rates, storage when capacity is positive |
| Processors | 1m | Per-processor load, packet and drop rates, hardware session counts and table size |
| Interface state, traffic and quality | 1m | Three separate walks. Counter64 octet deltas become bits per second. Interface speed uses ifHighSpeed |
| Interface attributes | 5m | Aliases, descriptions, types, duplex, estimated and measured bandwidth |
| Sensors, AV and IPS | 2m | Sensor alarm flag and unmodified reading. Security counters become event rates per index, including IPS severity and detection method |
| IPsec | 5m | Active SA tunnel count, tunnel state and traffic for discovered rows. Full index suffixes are preserved |
| Identity | 1h | Model OID, firmware, serial number, system name and description, AV and IPS database versions. Restrict access to host inventory |
| FortiGuard | 6h | Count and per-entry expiry text. See Latest data for individual contracts |

The SD-WAN discovery requires the check name, interface, member sequence and state. Optional performance readings can be missing without removing the state. Loss outside 0–100% and malformed measurements are discarded. The latency and jitter displays assume milliseconds for plain decimal strings. Verify these against FortiOS. Available and used kbps are multiplied by 1000 for bps. Health-check packets are cumulative totals. Voice discovery requires a numeric MOS from 1 to 5. An alive path can still fail an SLA target.

The device supplies sensor readings and contract expiry as strings. The template uses the hardware alarm flag. It makes no temperature unit guesses and does not generate license countdown alarms. A disk capacity of zero yields no disk items. An empty IPsec table yields no tunnel items. Compare the active-SA count and device inventory independently if tunnels are expected.

If a partial interface walk times out, check `fgt.attributes.walk` first. In a stress test, two accelerated hosts polling one simulator caused timeouts. Some optional alias and description items stayed unsupported after recovery because the simulator supplied no values for those indexes. Verify the raw walk and the individual fields before treating a missing alias as a device outage. These items do not feed automatic host inventory.

## Alerts and tuning

- The SNMP outage trigger uses five minutes without agent uptime. Other alerts depend on it. CPU and memory warnings default to 90% over three samples. Per-processor load uses `{$FGT.CORE.WARN}` at 95% over three samples.
- SD-WAN dead and unavailable are separate conditions after two and three consecutive samples respectively. The default performance warnings use 150 ms latency, 40 ms jitter and 5% loss. They are illustrative, independent of FortiOS SLA settings. Set the three `{$FGT.SDWAN.*.WARN}` macros to your policy before routing alerts.
- The minimum interface row count defaults to 1 per group. Optional inventory minimums default to 0. Set host-level `{$FGT.SDWAN.MIN}` to the stable number of expected check/member pairs to catch missing rows even if the device's reported total drops too. Use known stable minima for other groups. The SD-WAN reported-count consistency check remains active.
- Interface-down and tunnel-down alarms are opt-in. Set `{$FGT.LINK.ALERT:"wan1"}` to 1 for an exact interface name or `{$FGT.IPSEC.ALERT:"3.4"}` to 1 for an expected full tunnel index. Interface filtering uses `{$FGT.IF.MATCHES}`. Renumbering can change row identity, so recheck indexes after configuration changes. Discovery disables lost objects after 1 hour and deletes them after 30 days.

For a MySQL or MariaDB installation with SQL history, run the following from the repository root with SELECT access.

```sh
mysql --table --database=zabbix < tools/verify-fortigate.sql
```

Check for 17 direct items, 22 rules, zero unsupported checks, current samples and expected row counts. A zero value and a missing sample mean different things. Keep hostnames and output private.

## Validation scope

The operator confirmed the monitoring, automatic inventory, dashboard and trigger checks on a standalone FG-90G with FortiOS 7.6.9, Zabbix 7.4.14 and SNMPv3 authPriv. The monitoring checks showed zero unsupported items. Coverage depends on the SNMP view and enabled services. A passing field check does not guarantee every optional table or every failure path on other devices.

The 0.3.0 inventory update was imported and reimported in a Zabbix 7.4.14 PostgreSQL lab. Synthetic SNMPv2c polling populated all seven fields in automatic mode, preserved an unrelated asset tag and left a manual host's inventory unchanged. Existing serial and SD-WAN loss item IDs survived the update.

A clean Zabbix 7.4.14 PostgreSQL lab imported and reimported the template alongside the built-in FortiGate template and the separate FortiSwitch release. Accelerated five-second polling against two synthetic v2c agents exercised Counter64 rates, available bandwidth, optional inventory, composite tunnel indexes, a malformed latency value, a dead path and recovery, and a distinct unavailable path. Both profiles had zero unsupported items at the 0.2.0 check with 705 and 106 discovered items. The lab also verified NP7Lite packet rates, IPS severity rates, measured and used bandwidth, and MOS filtering. This was an accelerated functional check. Actual traffic and response times depend on the target. The probe tests include SNMPv3 authPriv with SHA-256 and both AES-128 and AES-256 on loopback.

## Choose the protocol

Run on the polling server using Python 3.9+ and Net-SNMP clients. Supply one management address or hostname, optionally followed by the configured UDP port. The probe never tries other versions automatically. The default is v2c for compatibility with the first probe.

| Version | Options | Collection |
|---|---|---|
| v1 | `--version 1 --ask-community` | GET and GETNEXT via snmpget and snmpwalk. Uses 32-bit interface counters |
| v2c | `--version 2c --ask-community` | GET and GETBULK via snmpget and snmpbulkwalk. Also accepts `--version 2` |
| v3 | `--version 3 --ask-v3` | SHA-256 authentication and AES-256 privacy (prompted default) |
| v3 | `--version 3 --ask-v3 --priv AES128` | SHA-256 authentication and AES-128 privacy |

First run an identity check with the same version and port as Zabbix. Select one command. Replace the documentation address with your private management address.

```sh
python3 tools/probe_fortigate.py 192.0.2.1 --version 1 --ask-community --identity-only
python3 tools/probe_fortigate.py 192.0.2.1 --version 2c --ask-community --identity-only
python3 tools/probe_fortigate.py 192.0.2.1 --version 3 --ask-v3 --identity-only
```

This checks only sysUpTime and sysObjectID. A timeout leaves the model unknown. If Zabbix works, check the target interface, version, port, community or user and the source address selected by `ip route get 192.0.2.1`. When Zabbix binds a different local address, append `--source-ip LOCAL_IPV4` to a prompted run. Check the SNMP access view and local-in policy. A v1 response does not imply v2c is enabled.

### Run a full inventory

Remove `--identity-only` to query additional read-only scalars and tables after confirming the FG-90G model. Defaults are 5 repetitions for GETBULK, 3 seconds and 1 retry. Each column is walked separately. The optional local MIB check accepts either filename as long as CORE comes first.

```sh
python3 tools/probe_fortigate.py 192.0.2.1 --version 3 --ask-v3 \
  --mibs '/private/FORTINET-CORE-MIB.mib' '/private/FORTINET-FORTIGATE-MIB.mib' \
  > fortigate-report.json
cat fortigate-report.json
```

**Default change** — `--version 3 --ask-v3` now uses SHA-256 and AES-256. You can also specify `--priv AES256` explicitly. If your Zabbix interface uses AES-128, add `--priv AES128`. The probe passes `-x AES-256` to both Net-SNMP clients and reports `privacyProtocol` in the JSON. If the client rejects the protocol, check the `-x` options in `snmpget -h` and `snmpbulkwalk -h` on the polling server. Use a Net-SNMP build with AES-256 support. The probe never retries with a weaker algorithm. Without `--ask-v3` or `--priv`, a v3 query uses the privacy protocol in your Net-SNMP profile.

Use a private terminal. Enter each passphrase exactly as configured, including punctuation and spaces. Do not add shell quoting. Each must be a single line of at least eight UTF-8 bytes without NUL. The probe derives SNMPv3 master keys and writes them to a temporary mode-0600 Net-SNMP profile. The keys are sensitive. The profile is removed on normal exit. For other credential formats or v3 algorithms, use a protected Net-SNMP authPriv profile and omit the prompt option. Keep credentials out of commands. The automated test exercises all three versions on loopback.

### Move from v1 to v3

1. Keep the existing poller running. Create a dedicated FortiGate SNMPv3 user with queries enabled, traps disabled unless required, security level auth-priv, SHA-256 and AES-256 where supported by both ends. Generate distinct strong authentication and privacy passphrases. Restrict SNMP to the management path and authorized poller using the appropriate local-in controls. Trap recipients do not restrict query sources.
2. Run the v3 identity check, then the v3 inventory. Confirm fresh values and complete 64-bit interface counters. V1 and v2c communities are transmitted in clear text, so keep any legacy tests on a trusted network.
3. Record the current Zabbix host interface settings. On the existing SNMP interface select SNMPv3, authPriv, SHA256 and the same privacy protocol as the device (AES256 in these examples) with the matching username and secrets. Leave the context empty unless configured. Start with max repetitions 5. Confirm Latest data continues updating and review unsupported items and the queue.
4. Restore the former interface settings if collection fails. Retire legacy queries only after confirming all monitoring consumers have migrated.

### Compare MIBs offline

```sh
python3 tools/probe_fortigate.py --mib-only --mibs /private/CORE.mib /private/GATE.mib
```

This mode needs neither SNMP credentials nor a target. It compares 83 selected identifiers (82 Fortinet objects and the model identifier) and base syntax tokens. It recognizes simple parent/arc declarations and never uses file content as commands or poll targets. It cannot validate every SMI definition or unit. Without files, `mibAudit` is null. Keep MIBs outside the repository.

## Interpret the report

- `mibAudit.differences` should be empty when all selected declarations match. Review any mismatch before selecting template objects. An unresolved definition can also reflect a different file layout. Both Counter32 and Gauge32 are supported for all six SD-WAN available and used bandwidth columns. `changedSyntax` lists differences from the pinned reference, including accepted variants. The probe skips unresolved OIDs, moved objects and unsupported syntax changes.
- `fg90g` checks the numeric model ID. `firmwareMatches769` checks the reported version string. Verify the firmware separately if that scalar is unavailable.
- `scalars` contains GET outcomes. A supported disk counter with zero capacity is insufficient evidence of usable storage. The serial number check reports only readability.
- Each column shows `[result, usable row count, observed value types]`. `complete` counts indexes shared by all columns in that group. `partial` counts indexes missing at least one column. Missing optional columns, denied access and timeouts need separate interpretation.
- Compare `processorTypes`, `processorLoad`, `processorPackets` and `npuSessions`. A reported processor type alone does not establish support for all counters. Probe complete counts require every column in the group. Discovery can retain rows with fewer columns, for example packet RX and TX without TX drops. Missing optional values can leave items without samples. Check freshness as well as unsupported state.
- `basicReadable` checks basic inventory. V1 reports `traffic32`, marks Counter64 metrics as `requiresV2OrV3` and leaves `coreCandidate` false. A 32-bit octet counter can wrap in about 34 seconds at 1 Gbit/s. Use v3 for reliable high-speed traffic monitoring.
- `coreCandidate` requires readable basic system metrics, at least one complete interface row in each of state, traffic and quality, and Counter64 octet columns. Review partial rows and compare with the device inventory separately.
- `sdwan` summarizes health-check/member pairs. Compare `advertisedRows`, `usableLinks`, `alive`, `dead` and `unavailable` with the FortiGate Performance SLA view at the same time. One physical link can appear in several checks. An alive link can still miss a configured SLA target. No rows can mean there are no applicable configured health checks or that the SNMP view omits them.
- Inspect `aliveMissingQuality` and `qualityFormats`. A missing value or a textual sentinel on an unavailable path must never become a fabricated zero. Unavailable optional bandwidth and packet columns do not suppress state discovery.
- Exit 0 means a successful identity check, completed offline comparison, readable v1 basics or a v2c/v3 core candidate, depending on mode. Exit 1 means incomplete checks and 2 means invalid input or an identity/access stop. Optional checks can fail even on exit 0.

Review the JSON before sharing it. It reports aggregate counts, types, protocol and format checks. It excludes addresses, credentials, raw sensor values, serial numbers, interface labels, check names, tunnel names and SNMP indexes. Keep raw walks and configuration exports private.

## Reference MIB details

The [pinned public MIB directory](https://github.com/librenms/librenms/tree/d1de34b47716bb8b99ec95cbfe6701760dc53cf7/mibs/fortinet) supplies the CORE and FORTIGATE references for automated comparison. Validate against the appliance's own exports with `--mibs`. The reference MIBs are downloaded only for the CI check.

| Reference | Interpretation |
|---|---|
| `fgt90g` | `1.3.6.1.4.1.12356.101.1.942` |
| `fgSysMemUsage`, `fgSysMemCapacity` | Percentage and total KB respectively |
| `fgSysSesRate1` | Average sessions per second over one minute |
| `fgVWLHealthCheckLinkEntry` | `1.3.6.1.4.1.12356.101.4.9.2.1`, indexed by health-check link ID |
| SD-WAN columns 2, 3, 14 and 4 | Check name, member sequence, interface and state. Alive is 0, dead is 1 and newer revisions support unavailable as 2 |
| SD-WAN columns 5, 6 and 9 | Latency, jitter and packet loss are DisplayString values. Confirm units on the device |
| SD-WAN columns 11–13 and 15–17 | Available and used bandwidth in kbps. Never apply octet rate conversion to these readings |
| `fgHwSensorEntValue` | Text with sensor-dependent meaning |
| `fgVpnTunEntStatus` | Down is 1 and up is 2. Preserve complete index suffixes |

The probe also checks optional IPsec counters, contract expiry columns, antivirus and IPS counters. It skips HA discovery, per-VDOM iteration, peer addresses, selectors, routing tables and connection lists.
