# FortiGate coverage and migration from mbdraks

[Stable deployment guide](fortigate.md) · [OID comparison, CSV](fortigate-oid-comparison.csv) · [Template](../templates/fortigate.yaml)

Use the [mbdraks 2.1.0 template](https://github.com/mbdraks/fortinet-zabbix/blob/fa10c7d368bf1ad32f251854328b5f43d6ba0e99/Template%20Net%20Fortinet%20FortiGate%20SNMP.yaml) as a checklist for existing monitoring. This project implements the standalone profile independently for Zabbix 7.4. The upstream YAML and vendor MIBs are excluded from this repository.

## What changed

| Area | Finding | Pilot behavior |
|---|---|---|
| SD-WAN | The upstream template labels available bandwidth in bytes. Columns 11–13 in the newer link entry are Gauge32 in kbps. | Multiply available and used kbps by 1,000 for bps. No rate conversion. Keep packet totals separate. Distinguish alive, dead and unavailable. |
| Discovery | Five referenced Fortinet index objects have MAX-ACCESS `not-accessible` in both revisions. | Use the suffixes of readable columns. A missing optional metric must not hide a member's health state. |
| Processors | The legacy packet filter selects NP6Lite. Newer MIBs define additional processor types. | Discover RX and TX by capability, label NP7Lite when reported and keep unknown processor OIDs. Collect per-processor load, drop rates and NPU sessions when available. |
| Interfaces | Estimated and measured bandwidth have separate objects. | Keep estimates and measurements separate from actual throughput. Calculate traffic from 64-bit IF-MIB octet counters. Discover duplex independently. |
| Security | A fixed IPS row suffix can miss returned indexes. | Use discovered indexes for severity and detection method rates. Collect AV and IPS database versions, including extended versions. |
| HA | The same OID changed name from `fgHaStatsMasterSerial` to `fgHaStatsPrimarySerial`. | Outside the standalone profile. |

### FortiOS 7.x additions

The target FORTIGATE MIB records these additions. Revision dates describe the MIB history. Use the SNMP view on each appliance to establish availability for that build, model and configuration.

| MIB revision | Additional coverage | Probe fields |
|---|---|---|
| 2022-02-16 | SD-WAN used bandwidth in both directions and combined, voice mean opinion score (MOS) and codec | `sdwanUsed`, `sdwanVoice` |
| 2022-09-23 | Measured upstream and downstream bandwidth | `measured` |
| 2022-10-07 | Processor TX drop rate | `processorPackets` |
| 2023-09-21 | Free and freeable memory | `fgSysFreeMemUsage`, `fgSysFreeableMemUsage` |
| 2024-08-07 | NP7Lite processor identity | `processorTypes` |

## Reading the comparison

The [upstream repository](https://github.com/mbdraks/fortinet-zabbix/tree/fa10c7d368bf1ad32f251854328b5f43d6ba0e99) supplies the baseline YAML, CORE revision 2020-01-30 and FORTIGATE revision 2019-10-28. Target revisions are CORE 2025-03-17 and FORTIGATE 2026-08-04.

The CSV captures the 0.2.0 OID comparison. Versions 0.3.0 and 1.0.0 reuse the same SNMP sources. The CSV has 199 distinct numeric base OIDs across the two templates. It groups scalar instances and table indexes under their object, counts discovery and preprocessing references and excludes walk roots, traps and non-SNMP items. A shared OID can have different units, preprocessing, alarms and history. Standard objects have blank Fortinet MIB fields.

| Measure | Count |
|---|---:|
| Upstream references | 164 |
| Fortinet objects found in target MIBs | 142 of 142 |
| Readable by MIB definition / index-only | 137 / 5 |
| Standard objects in upstream | 22 |
| Standalone pilot 0.1.0 / 0.2.0 | 54 / 100 |
| Shared between upstream and 0.2.0 | 65 |
| Additional in 0.2.0 relative to upstream | 35 |

Filter `mbdraks_2_1_0=yes` and `pilot_0_2_0=no` to review the 99 exclusions. These cover wireless controllers (41), HA (22), VDOM scope (13), shaping (12), index-only objects (5), site inventory (2), ENTITY-MIB (2) and SSL VPN (2). Retain monitoring you use in these areas. Also check ICMP, trap handling, inventory updates, actions, graphs and local overrides separately. They are outside the numeric OID comparison.

## Protect existing monitoring

1. Export the installed template from Zabbix 7.4 and keep it private. A clean import of the exact upstream file failed in our 7.4.14 lab. Its declared 5.2 schema rejected `uuid` on discovery rule 8 (`fgVpnTunEntPhase2Name`). Previously installed or upgraded copies can differ.
2. Keep the current host and its working SNMPv3 interface intact. Run the expanded probe from the poller. Check the optional groups as well as `coreCandidate`.
3. Import the [pilot](fortigate.md) on a separate host with the same SNMPv3 settings. Exclude the pilot host from notification actions. Check polling load and compare readings over at least one busy period and one six-hour inventory cycle. Check discovery counts, freshness, SD-WAN values against Performance SLA, trigger behavior and the queue.
4. Decide which legacy functions must remain before any cutover. The `fgt.*` items have separate histories. Reusing an OID does not transfer an item ID. Avoid **Unlink and clear**. To roll back the test, disable the pilot host. Keep old data according to your retention requirements.

An upgrade from **this project's 0.1.0** follows a different path. Reimport with **Update existing** and leave **Delete missing** off. We verified that the existing SD-WAN loss item kept its ID on both lab hosts. This check covers the pilot upgrade only.
