# Deployment and operations

## Check the switch

Run from the Zabbix polling server with the same SNMP view and source IP as Zabbix. The helper requires Python 3.9+ and Net-SNMP `snmpget` and `snmpbulkwalk`. Replace the documentation address below. Never place production credentials on the command line.

```sh
python3 tools/probe.py 192.0.2.10 --ask-community
```

For v3, configure a private Net-SNMP profile containing the username, authPriv protocols and credentials. Use the same security settings in Zabbix.

```sh
python3 tools/probe.py 192.0.2.10 --version 3
```

The v2c prompt writes a temporary mode-0600 Net-SNMP profile inside a private directory. Use an existing protected profile without the prompt for communities with unsupported characters. The helper only reads identified OIDs on the single target. Defaults are 5 repetitions, 3 seconds and 1 retry. Exit 0 means core candidate, 1 means incomplete core and 2 means invalid input or failed uptime check.

- `coreCandidate` requires the FortiSwitch branch, system scalars, memory pair and at least one complete row in each required interface group. It cannot certify hardware support. Check the actual counts.
- `columns` lists individual read outcomes in the order shown in the [MIB reference](mibs.md). `complete` counts shared indexes. `counts` shows column sizes. Hardware class counts include only fans and power supplies.
- An empty optional table is valid. A timeout can indicate an access or transport problem. Investigate access and model support independently. Never force a missing OID to zero.
- For example, 5 state rows and 4 traffic rows means only four indexes carry every required traffic value. Determine which interface is absent before accepting coverage.
- On devices that struggle with longer walks, repeat with `--repetitions 3`. Reducing repetitions increases the number of round trips. Check response completeness and timing.

### PoE exceptions

A readable detection table can contain placeholder rows. The probe recognizes FS-124F (non-PoE), FS-124F-POE and FS-110G-FPOE by sysObjectID. It keeps the observed row count for diagnostics.

- `nonPoEModel` excludes PoE ports and budget for FS-124F even if the agent returns disabled entries.
- `allDisabledNoBudget` means the table is entirely disabled and the main PSE group is unavailable. Confirm PoE capability before relying on the rows. The template explicitly skips the FS-124F placeholder table. On other models it can still show disabled entries. An administratively disabled PoE switch can produce this result too.
- `verifyDetectionStates` indicates an unexpected detection code or format. Review the agent and MIB before relying on this reading.
- A readable budget and all ports disabled can coexist. This does not indicate a fault. A sensor type of 1 means Other. Keep its raw value without assuming degrees or RPM.

## Automatic host inventory

FortiSwitch 1.1.0 adds seven inventory links. Firmware and model ID already run hourly. A new hourly walk reads the system name and two possible serial sources. This brings the total to 15 scheduled SNMP items. One walk can require several requests. The six new dependent items generate no SNMP requests.

### Upgrade from 1.0.0 or 0.2.0

1. Export the current template and check the seven fields on **all linked hosts**. Save values you need to keep. Automatic inventory can replace these fields. Zabbix can reject a second item mapped to an already assigned field. Review existing inventory links on other templates first.
2. In **Data collection → Templates → Import**, select `fortiswitch.yaml`. Enable **Update existing** and **Create new** for the relevant objects, including items. Leave **Delete missing** off. Review local customizations in the diff and retain the existing host links. Do not unlink and clear.
3. In **Data collection → Hosts**, open the switch. Under **Inventory**, choose **Automatic** and click **Update**. The host setting applies to all of its mapped items. No server-wide setting or SNMP credential change is required.
4. After the server picks up the changes, run **Execute now** on **Model object ID** (`fsw.objectid`), **Firmware** (`fsw.version`) and **System name and serial number raw walk** (`fsw.inventory.walk`). Alternatively wait for the next hourly poll.
5. Check **Inventory → Hosts** and compare the seven fields with the device. The final table in [verify-fortiswitch.sql](../tools/verify-fortiswitch.sql) shows the inventory mode, number of linked fields and presence flags. A populated field may contain an older value. Compare its source in **Monitoring → Latest data**.

| Host inventory field | Item | Value |
|---|---|---|
| Name | `fsw.name` | SNMP sysName. This leaves the Zabbix host and visible names unchanged |
| Serial number A | `fsw.serial` | fsSysSerial, falling back to fnSysSerial |
| OS | `fsw.inventory.os` | FortiSwitchOS and a parsed three-part version |
| OS (Full details) | `fsw.version` | Original firmware string, including the build when present |
| Vendor | `fsw.inventory.vendor` | Fortinet for a recognized switch identifier |
| Type | `fsw.inventory.type` | Switch for a recognized switch identifier |
| Model | `fsw.inventory.model` | FortiSwitch 110G-FPOE, 124F or 124F-POE from sysObjectID |

The template does not assign site fields such as contacts, location, notes or asset tags. Missing or unrecognized identity data leaves the corresponding field unchanged. Recheck old values after replacing a switch. **Manual** mode stops automatic updates across the host.

The [probe](../tools/probe.py) reports only the read status of `sysName`, `fsSysSerial` and `fnSysSerial` in its `inventory` section. These optional values do not determine `coreCandidate`. If Name is missing, verify sysName and the read view. If both serial objects are absent, check access and firmware support. Never publish serial values. Unknown models retain the raw `fsw.objectid` for identification.

## Upgrade from 0.1.0

The retained template is **FortiSwitch by SNMP**. Its UUID and original core keys are unchanged. The six old add-ons are separate objects in Zabbix. Importing the consolidated template does not delete them.

1. Export your existing templates and host settings. Inspect the old add-ons for host and template links. Optionally run `mysql --table --database=zabbix < tools/check-upgrade.sql` with read access. Check **all_links** for the six add-ons. The retained core may already be linked.
2. **If an old add-on is linked**, first check for overlapping `fsw.*` keys. Do not update the linked core on a host that also inherits these keys. Preserve history and test the migration on a separate host. Plain unlink retains local objects that can collide with the new definitions. Unlink and clear can delete history. The automatic import path was tested with unused add-ons only.
3. **If the old add-ons are unused**, import the new YAML with **Update existing** and **Create new** enabled for the relevant objects. Leave **Delete missing** off. Review the diff before importing. If the core is linked, discovery of the additional tables starts automatically.
4. To keep only one entry in **Data collection → Templates**, select only the unused old templates named **FortiSwitch PoE ports by SNMP**, **FortiSwitch PoE budget by SNMP**, **FortiSwitch sensors by SNMP**, **FortiSwitch hardware by SNMP**, **FortiSwitch spanning tree by SNMP** and **FortiSwitch VLANs by SNMP**. After checking for custom changes, use **Delete** on those six only. Keep **FortiSwitch by SNMP**.
5. Link the retained template once if needed. Verify 33 fixed items, 13 fixed triggers and 11 discovery rules at template level.

## Import and link

Create a directly polled host or use the existing switch host. Configure a working SNMP interface on UDP 161 with protected credentials. Start with max repetitions 5 if the probe succeeded at 5. The combined requests setting for legacy items can stay unchanged. A Zabbix walk may require several GetBulk exchanges.

Import the single YAML file under **Data collection → Templates**. The new group is **Templates/Network devices/Fortinet SNMP**. Check collisions with existing template names and item keys before updating. For an upgrade, enable updates to this project's objects, review the diff and keep deletion of missing objects disabled.

Under **Data collection → Hosts**, link **FortiSwitch by SNMP**. Wait for discovery and at least two subsequent counter samples. Raw walks have history disabled by design. Check `fsw.state.rows`, `fsw.traffic.rows`, `fsw.quality.rows`, `fsw.cpu` and `fsw.mem.percent`. The dashboard **FortiSwitch overview** has Health, Bandwidth and Errors and discards pages. Firmware and object ID are hourly checks.

## Set host macros

| Macro | Default | Meaning |
|---|---|---|
| `{$FSW.IF.MATCHES}` | `^.+$` | Interface name filter for all three core discoveries |
| `{$FSW.LINK.ALERT}` | 0 | Enable for expected links only using a context |
| `{$FSW.CPU.WARN}`, `{$FSW.MEM.WARN}` | 90 | Percent, three samples above threshold |
| `{$FSW.UTIL.WARN}` | 90 | Percent of the latest positive speed in either direction |
| `{$FSW.ERRORS.WARN}`, `{$FSW.DISCARDS.WARN}` | 1, 10 | Packets/s in either direction, three samples above threshold |
| `{$FSW.POWER.WARN}` | 90 | Percent of rated group watts |
| `{$FSW.TEMP.WARN}` | 75 | °C, adjust to equipment limits |
| `{$FSW.<GROUP>.MIN}` | 1 for core, 0 for optional | Minimum complete rows before interface name filters |

For the last row substitute STATE, TRAFFIC, QUALITY, POE, POWER, SENSOR, HARDWARE, STP or VLAN. Set each count to a stable, known minimum for this device. A core minimum of one detects an empty result but can miss partial loss. A zero optional minimum disables that inventory alert, including its no-data test. It leaves discovery and per-instance alarms active.

Set the host macro `{$FSW.LINK.ALERT:"port1"}` to `1` for an uplink whose exact ifName is `port1`. The trigger requires at least three consistent admin-up and oper-down readings in four minutes, with recent data. An idle access port stays silent by default. Allow up to a discovery heartbeat for a changed interface name filter. Lost items are disabled after one hour and deleted after 30 days. Review retention before narrowing filters. If an ifIndex is reused, the existing item history follows that index.

The uptime alarm uses a five-minute no-data window. Other triggers and prototypes depend on it. All optional walks run on every linked host. The template accepts an empty optional inventory by default. A positive minimum enables its missing-data alert. Use alert routing or host maintenance during the pilot. A walk that loses an individual row discards the missing sample. Watch complete-row counts and timestamps to detect stale readings.

## Acceptance and rollback

1. Check expected model and firmware, memory units, CPU, switch uptime and interface labels. Agent uptime can wrap or restart independently of the switch.
2. Confirm one busy link against switch counters using matching time windows. Check both directions. Verify capacity and error rates, including idle ports.
3. Check optional rows and set a minimum for each supported table. Compare PoE group and port identity against the switch UI. An independent PSE index must never be treated as an ifIndex. Validate sensor scale, hardware slots, VLANs and STP in the device UI.
4. Observe at least 24 hours covering a busy period, two discovery cycles and all hourly items. Check unsupported items and rules, timestamps, queue, preprocessing utilization and alert noise. Test failure and recovery in a lab or approved maintenance window.
5. Retain old monitoring until dashboard and trigger references have migrated. Export existing templates and record assignments and macro overrides before changes.

To roll back, disable the new host's `fsw.` polling items and discovery rules, review their no-data alerts, and restore the old active checks. Plain **Unlink** leaves items behind. **Unlink and clear** removes inherited objects and can destroy associated history. Do not clear existing monitoring as part of this pilot.


## Verify collection from MySQL or MariaDB

Run the optional [read-only report](../tools/verify-fortiswitch.sql) in the Linux shell on a system with database access. Use an account with SELECT access to the Zabbix database. Replace the schema name as needed.

```sh
mysql --table --database=zabbix < tools/verify-fortiswitch.sql
```

The first table always shows the selected database and counts on a successful query. A zero template count means no template with the core uptime key was found. A positive template count with zero active hosts means the template may only be imported or the host or item is disabled. A silent redirected batch of SELECT statements can simply mean no matching rows. Check the client exit code and stderr for actual errors.

The report counts enabled host checks whose keys start with `fsw.`. With default filters, expect two state items per complete state row, three per traffic row and four per quality row. Graph counts equal the sum of complete traffic and quality rows. After 15 minutes compare **fresh_3m** to **items** for each family. Sample counts require SQL history storage. The report includes host names, so redact output before public sharing.
