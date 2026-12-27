# FortiGate 90G monitoring for Zabbix 7.4

**Stage 1 · Read-only capability probe** · [Download the standalone Python script](https://raw.githubusercontent.com/kayesshu/zabbix-fortinet-snmp/main/tools/probe_fortigate.py)

This pilot targets a directly polled, standalone FG-90G running FortiOS 7.6.9 with SD-WAN enabled and multi-VDOM mode disabled. It collects evidence for one future FortiGate template. There is no FortiGate YAML to import at this stage. No FortiSwitch settings change.

## Run on the polling server

Use Python 3.9+ with Net-SNMP `snmpget` and `snmpbulkwalk`. Use a read-only view permitted from the same source address Zabbix uses. Run from a private terminal. Replace the documentation address and paths with local values.

```sh
python3 tools/probe_fortigate.py 192.0.2.1 --ask-community \
  --mibs '/private/FORTINET-CORE-MIB.mib' '/private/FORTINET-FORTIGATE-MIB.mib' \
  > fortigate-report.json
cat fortigate-report.json
```

The hidden v2c prompt uses a temporary mode-0600 Net-SNMP profile. For characters outside the supported prompt set, use a protected Net-SNMP profile and omit `--ask-community`. For v3, use a private authPriv profile with `--version 3`. Keep credentials out of commands. The automated wire test uses v2c.

The script only runs GET and GETBULK walks on one specified host. It checks the standard agent uptime and object ID first and stops before vendor requests if the FG-90G identity cannot be verified. Defaults are 5 repetitions, 3 seconds and 1 retry. Each column is walked separately, so a large interface or tunnel inventory can take time. This is a one-time inventory, separate from Zabbix polling.

The optional `--mibs` argument takes the two files in CORE then FORTIGATE order, regardless of filename. It compares 43 selected identifiers and base syntax tokens to a fixed reference. It recognizes simple parent/arc declarations, skips unresolved or mismatched objects and never uses file content as commands or as poll targets. It cannot validate every SMI definition, enumeration, unit or description. Without these files, `mibAudit` is null and only the reference OIDs are used. MIBs stay local. Keep them outside the repository.

## Interpret the report

- `mibAudit.differences` should be empty when all selected declarations match. Review any mismatch before selecting template objects. An unresolved definition can also reflect a different file layout.
- `fg90g` checks the numeric model ID. `firmwareMatches769` checks the reported version string. Verify the firmware separately if that scalar is unavailable.
- `scalars` contains GET outcomes. A supported disk counter with zero capacity is insufficient evidence of usable storage. The serial number check reports only readability.
- Each column shows `[result, usable row count, observed value types]`. `complete` counts indexes shared by all columns in that group. `partial` counts indexes missing at least one column. Missing optional columns, denied access and timeouts need separate interpretation.
- `coreCandidate` requires readable basic system metrics, at least one complete interface row in each of state, traffic and quality, and Counter64 octet columns. Review partial rows and compare with the device inventory separately.
- `sdwan` summarizes health-check/member pairs. Compare `advertisedRows`, `usableLinks`, `alive` and `dead` with the FortiGate Performance SLA view at the same time. One physical link can appear in several checks. An alive link can still miss a configured SLA target. No rows can mean there are no applicable configured health checks or that the SNMP view omits them.
- Inspect `aliveMissingQuality` and `qualityFormats`. A missing value or a textual sentinel on an unavailable path must never become a fabricated zero. Unavailable optional bandwidth and packet columns do not suppress state discovery.
- Exit 0 means core candidate, 1 means incomplete core and 2 means invalid input or an identity/access stop. Optional checks can fail even on exit 0.

Review the JSON before sharing it. It reports aggregate counts, types, protocol and format checks. It excludes addresses, credentials, raw sensor values, serial numbers, interface labels, check names, tunnel names and SNMP indexes. Keep raw walks and configuration exports private.

## Reference MIB details

The [pinned public MIB directory](https://github.com/librenms/librenms/tree/d1de34b47716bb8b99ec95cbfe6701760dc53cf7/mibs/fortinet) supplies the CORE and FORTIGATE references for automated comparison. Validate against the appliance's own exports with `--mibs`. The reference MIBs are downloaded only for the CI check.

| Reference | Interpretation |
|---|---|
| `fgt90g` | `1.3.6.1.4.1.12356.101.1.942` |
| `fgSysMemUsage`, `fgSysMemCapacity` | Percentage and total KB respectively |
| `fgSysSesRate1` | Average sessions per second over one minute |
| `fgVWLHealthCheckLinkEntry` | `1.3.6.1.4.1.12356.101.4.9.2.1`, indexed by health-check link ID |
| SD-WAN columns 2, 3, 14 and 4 | Check name, member sequence, interface and state. Alive is 0 and dead is 1 |
| SD-WAN columns 5, 6 and 9 | Latency, jitter and packet loss are DisplayString values. Confirm units on the device |
| SD-WAN columns 11 and 12 | Available bandwidth in kbps. Never apply octet rate conversion to these readings |
| `fgHwSensorEntValue` | Text with sensor-dependent meaning |
| `fgVpnTunEntStatus` | Down is 1 and up is 2. Preserve complete index suffixes |

The probe also checks optional IPsec counters, contract expiry columns, antivirus and IPS counters. It skips HA discovery, per-VDOM iteration, peer addresses, selectors, routing tables and connection lists.
