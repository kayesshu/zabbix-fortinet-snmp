# FortiManager VM by SNMP 1.0.0

The operator verified monitoring and all four dashboards on a directly polled FortiManager VM running 7.4.10 build 2778. This template targets Zabbix 7.4. FortiAnalyzer has its own template.

## Upgrade from 0.1.1

Only the version and description changed. The 0.1.1 pilot can continue polling without reimport. To display `7.4-1.0.0`, export local edits and import the stable YAML with **Update existing** enabled for Templates. Skip updates to Template dashboards and leave **Delete missing** off. Keep the host linked. The Zabbix 7.4.14 lab upgrade preserved all 152 discovered item IDs and all four page IDs with these settings. Updating dashboards can recreate their page IDs.

## Install without disturbing production monitoring

1. Confirm the VM reports sysObjectID `1.3.6.1.4.1.12356.103.1.64`. A recent matching probe is sufficient. For a new VM, run the [VM probe](forti-vm.md#check-the-vms-first).
2. In **Data collection → Templates → Import**, select [fortimanager.yaml](../templates/fortimanager.yaml). Leave **Delete missing** off. For upgrades from 0.1.0, export custom edits first and enable **Update existing** for Templates and Template dashboards.
3. For an existing host, check [inventory ownership](forti-vm.md#inventory-ownership) before linking. Change the example technical host names in the SQL file to match your installation. Existing Name, OS or Serial number A mappings can prevent linking, even if the old item is disabled.

   ```bash
   mysql --table zabbix < tools/check-forti-vm-inventory.sql
   ```

4. If the production host has older templates, create a separate pilot host with its own technical name and the same SNMP endpoint. Keep its notifications out of production actions. If the VM template is already linked, upgrade it in place. Avoid duplicate pilot hosts.
5. Link only **FortiManager VM by SNMP** on the pilot. Use the same read-only credentials and SNMP version as the successful probe, max repetitions 5, and **Inventory → Automatic**. If every traffic pair is 64-bit, set the host macro `{$FMGVM.TRAFFIC.INTERVAL}` to `1m` to poll the traffic walk four times less often. Retain the 15-second default for mixed counter widths.
6. Allow 15–30 minutes for discovery and rate samples. Inventory may take one hour. To refresh early, use **Execute now** on the model OID, name, firmware and serial SNMP sources.

   ```bash
   mysql --table zabbix < tools/verify-forti-vm.sql
   ```

Read the rows for the pilot host and the marker `fmgvm.uptime`. The report also includes FortiAnalyzer if present. Expect 16 direct SNMP items, five discovery rules, no unsupported or pending items after collection settles, and seven populated inventory fields with the required SNMP access. Raw walks have history disabled.

## Reference profile and lab results

A direct SNMPv2c probe of firmware 7.4.10 build 2778 returned 12 complete interfaces with 64-bit traffic counters, 20 ADOMs and one managed device. A simulation of these row counts on Zabbix 7.4.14 produced the following results with the default discovery filter.

| Discovery | Rows | Items per row | Fresh discovered items |
|---|---:|---:|---:|
| State | 12 | 2 | 24 |
| Traffic and speed | 12 | 3 | 36 |
| Errors and discards | 12 | 4 | 48 |
| ADOMs | 20 | 2 | 40 |
| Managed devices | 1 | 4 | 4 |
| Total | | | 152 |

These are reference counts. Changes in devices, ADOMs, SNMP access or filters affect the total. The simulation used accelerated polling and synthetic readings. Immediately after the lab server started, memory utilization briefly lacked source samples and recovered on the next poll. Investigate any repeated or persistent errors.

## Field acceptance

- **System** should show uptime, firmware, resource metrics, row counts and both graphs.
- **Management** should show reported and discovered counts, VDOM count and HA mode. Compare ADOM device and policy package counts and all four per-device statuses in Latest data with FortiManager.
- **Bandwidth** and **Errors and discards** should show interface graphs. Use the widget page controls to review the remaining interfaces.
- Confirm inventory and sample freshness in the report. Check the server log for repeated failures. Leave connection and synchronization alarms off until statuses have been checked. The [VM guide](forti-vm.md#what-to-compare-with-the-appliance) lists the opt-in macros.
- Keep production monitoring in place until field acceptance. To end the trial, disable the separate pilot host.
