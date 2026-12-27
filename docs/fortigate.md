# FortiGate 90G monitoring for Zabbix 7.4

**Stage 1 · Read-only capability probe** · [Download the standalone Python script](https://raw.githubusercontent.com/kayesshu/zabbix-fortinet-snmp/main/tools/probe_fortigate.py)

This pilot targets a directly polled, standalone FG-90G running FortiOS 7.6.9 with SD-WAN enabled and multi-VDOM mode disabled. It collects evidence for one future FortiGate template. There is no FortiGate YAML to import at this stage. No FortiSwitch settings change.

## Choose the protocol

Run on the polling server using Python 3.9+ and Net-SNMP clients. Supply one management address or hostname, optionally followed by the configured UDP port. The probe never tries other versions automatically. The default is v2c for compatibility with the first probe.

| Version | Options | Collection |
|---|---|---|
| v1 | `--version 1 --ask-community` | GET and GETNEXT via snmpget and snmpwalk. Uses 32-bit interface counters |
| v2c | `--version 2c --ask-community` | GET and GETBULK via snmpget and snmpbulkwalk. Also accepts `--version 2` |
| v3 | `--version 3 --ask-v3` | Authenticated and encrypted GET and GETBULK with SHA-256 and AES-128 |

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

Use a private terminal. Hidden prompts use a temporary mode-0600 Net-SNMP profile. For other credential formats or v3 algorithms, use a protected Net-SNMP authPriv profile and omit the prompt option. Keep credentials out of commands. The automated test exercises all three versions on loopback.

### Move from v1 to v3

1. Keep the existing poller running. Create a dedicated FortiGate SNMPv3 user with queries enabled, traps disabled unless required, security level auth-priv, SHA-256 and AES-128. Generate distinct strong authentication and privacy passphrases. Restrict SNMP to the management path and authorized poller using the appropriate local-in controls. Trap recipients do not restrict query sources.
2. Run the v3 identity check, then the v3 inventory. Confirm fresh values and complete 64-bit interface counters. V1 and v2c communities are transmitted in clear text, so keep any legacy tests on a trusted network.
3. Record the current Zabbix host interface settings. On the existing SNMP interface select SNMPv3, authPriv, SHA256 and AES128 with the matching username and secrets. Leave the context empty unless configured. Start with max repetitions 5. Confirm Latest data continues updating and review unsupported items and the queue.
4. Restore the former interface settings if collection fails. Retire legacy queries only after confirming all monitoring consumers have migrated.

### Compare MIBs offline

```sh
python3 tools/probe_fortigate.py --mib-only --mibs /private/CORE.mib /private/GATE.mib
```

This mode needs neither SNMP credentials nor a target. It compares 43 selected identifiers and base syntax tokens. It recognizes simple parent/arc declarations and never uses file content as commands or poll targets. It cannot validate every SMI definition or unit. Without files, `mibAudit` is null. Keep MIBs outside the repository.

## Interpret the report

- `mibAudit.differences` should be empty when all selected declarations match. Review any mismatch before selecting template objects. An unresolved definition can also reflect a different file layout. Both Counter32 and Gauge32 are supported for the two SD-WAN available bandwidth columns. `changedSyntax` lists differences from the pinned reference, including accepted variants. The probe skips unresolved OIDs, moved objects and unsupported syntax changes.
- `fg90g` checks the numeric model ID. `firmwareMatches769` checks the reported version string. Verify the firmware separately if that scalar is unavailable.
- `scalars` contains GET outcomes. A supported disk counter with zero capacity is insufficient evidence of usable storage. The serial number check reports only readability.
- Each column shows `[result, usable row count, observed value types]`. `complete` counts indexes shared by all columns in that group. `partial` counts indexes missing at least one column. Missing optional columns, denied access and timeouts need separate interpretation.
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
| SD-WAN columns 11 and 12 | Available bandwidth in kbps. Never apply octet rate conversion to these readings |
| `fgHwSensorEntValue` | Text with sensor-dependent meaning |
| `fgVpnTunEntStatus` | Down is 1 and up is 2. Preserve complete index suffixes |

The probe also checks optional IPsec counters, contract expiry columns, antivirus and IPS counters. It skips HA discovery, per-VDOM iteration, peer addresses, selectors, routing tables and connection lists.
