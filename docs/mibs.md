# MIB and collection reference

The YAML is the source of truth. Numeric OIDs keep the Zabbix runtime independent of local MIB parsing. Read the [Fortinet SNMP guide](https://docs.fortinet.com/document/fortiswitch/7.4.8/fortiswitchos-administration-guide/261585/snmp) for the support portal location of FORTINET-CORE-MIB and FORTINET-FORTISWITCH-MIB for your build. Compare the model object ID with the [FortiSwitch model list](https://docs.fortinet.com/document/fortiswitch/7.4.8/fortiswitchos-administration-guide/91564/appendix-c-snmp-oids-for-fortiswitch-models).

The reference used here is the Fortinet module [mirrored by LibreNMS](https://github.com/librenms/librenms/blob/d1de34b47716bb8b99ec95cbfe6701760dc53cf7/mibs/fortinet/FORTINET-FORTISWITCH-MIB) dated 2024-01-05. Confirm against the MIB for the deployed firmware. No vendor MIBs are redistributed. Some vendor sensor and PSU fields are notification-only. These templates perform polling and do not receive traps.

## System

| Symbol | Numeric instance | Interval | Interpretation |
|---|---|---|---|
| sysUpTime | `1.3.6.1.2.1.1.3.0` | 1m | TimeTicks × 0.01 → seconds |
| sysObjectID | `1.3.6.1.2.1.1.2.0` | 1h | Model identifier |
| fsSysVersion | `1.3.6.1.4.1.12356.106.4.1.1.0` | 1h | Firmware string |
| sysName | `1.3.6.1.2.1.1.5.0` | 1h | Inventory Name |
| fsSysSerial | `1.3.6.1.4.1.12356.106.1.1.1.0` | 1h | Preferred inventory serial |
| fnSysSerial | `1.3.6.1.4.1.12356.100.1.1.1.0` | 1h | CORE-MIB serial fallback |
| fsSysCpuUsage | `1.3.6.1.4.1.12356.106.4.1.2.0` | 1m | Percent |
| fsSysMemUsage | `1.3.6.1.4.1.12356.106.4.1.3.0` | 1m | Used KB |
| fsSysMemCapacity | `1.3.6.1.4.1.12356.106.4.1.4.0` | 1m | Physical KB |

The inventory walk also includes sysObjectID so that the walk can succeed when the serial and name columns are absent. Only instance zero supplies inventory values. The observed model root is `1.3.6.1.4.1.12356.106.1`. The reference MIB declares fsModel under `1.3.6.1.4.1.12356.106.5`. The mappings accept either root.

| Suffix | Symbol | Model |
|---|---|---|
| 1102 | sm10gf | FortiSwitch 110G-FPOE |
| 12410 | s124fn | FortiSwitch 124F |
| 12411 | s124fp | FortiSwitch 124F-POE |

Memory uses one walk of the two scalar roots, matching instance 0. The percentage is computed only from a shared sample with positive capacity. This avoids a startup race between two items. SNMP views that allow GET but restrict walks may require adjustment.

## Table groups

All roots in this table are relative to `1.3.6.1.2.1`. The probe lists columns in the same order. Numbers in braces show alternative column suffixes.

| Group | Column roots | Interval | Semantics |
|---|---|---|---|
| state | `31.1.1.1.1`, `2.2.1.{7,8}` | 1m | ifName, ifAdminStatus, ifOperStatus |
| traffic | `31.1.1.1.{1,6,10,15}` | 1m | ifName, ifHCInOctets, ifHCOutOctets, ifHighSpeed |
| quality | `31.1.1.1.1`, `2.2.1.{14,20,13,19}` | 1m | ifName, in/out errors, in/out discards |
| poe | `105.1.1.1.6` | 2m | pethPsePortDetectionStatus, group.port |
| power | `105.1.3.1.1.{2,4}` | 2m | pethMainPsePower and pethMainPseConsumptionPower in watts |
| sensor | `99.1.1.1.{1,2,3,4,5}` | 2m | Type, scale, precision, value, operational status |
| hardware | `47.1.1.1.1.5`, `131.1.1.1.3` | 2m | entPhysicalClass, entStateOper by entPhysicalIndex |
| stp | `17.2.15.1.3` | 2m | dot1dStpPortState by bridge port |
| vlan | `17.7.1.4.3.1.1` | 5m | dot1qVlanStaticName by VLAN index |

Each optional walk also queries the sysObjectID root `1.3.6.1.2.1.1.2` so the result remains parseable when the table is empty. The model row is removed before counting and discovery. FS-124F (model ID 12410) skips both PoE discoveries even when its agent returns disabled placeholder rows. The probe reads the model separately.

Each table group has a walk master and dependent discovery. Only rows with all required columns are eligible. Missing speed can exclude a traffic row while the same port remains available in state discovery. The separate walks trade repeated name reads for independent discovery and fault isolation. A master represents one scheduled item and may generate multiple packets.

- [IF-MIB](https://www.rfc-editor.org/rfc/rfc2863) uses independent ifIndex keys. Counter64 octet rates become bits/s after change per second × 8. ifHighSpeed is multiplied by 1,000,000. Zero speed suppresses utilization alerts. Counter resets can leave a gap while the rate baseline is rebuilt. Error and discard counters are Counter32.
- [POWER-ETHERNET-MIB](https://www.rfc-editor.org/rfc/rfc3621) reports PSE group totals. Per-port delivery state does not establish per-port wattage.
- [ENTITY-SENSOR-MIB](https://www.rfc-editor.org/rfc/rfc3433) exposes raw metrics. Celsius and RPM items use raw × 10^((scale − 9) × 3 − max(precision, 0)). Ignore sentinel readings, invalid metadata and non-OK state for normalized values. A negative precision describes accuracy.
- [ENTITY-MIB](https://www.rfc-editor.org/rfc/rfc6933) with [ENTITY-STATE-MIB](https://www.rfc-editor.org/rfc/rfc4268) requires matching power supply or fan class and operational status. Empty or disabled bays may require site-specific alert policy.
- [BRIDGE-MIB](https://www.rfc-editor.org/rfc/rfc4188) covers common spanning tree. Blocking may be intentional. Only broken state alerts. [Q-BRIDGE-MIB](https://www.rfc-editor.org/rfc/rfc4363) covers named static VLAN rows. No per-instance MSTP, port membership or topology inference is performed.
