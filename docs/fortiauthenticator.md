# FortiAuthenticator VM by SNMP · 1.0.0

One Zabbix 7.4 template for FortiAuthenticator VM 8.0.5 build 0235, model OID
`1.3.6.1.4.1.12356.113.100.101`. The validation baseline has six interfaces. Discovery adapts to the available interfaces. It uses
numeric OIDs and includes triggers, graphs, discovery, seven automatic inventory
fields and one dashboard. The probe and SQL are optional validation tools.
Zabbix polls the appliance directly.

## Upgrade from 0.2.0

The YAML changes only the template description and vendor version. Keep the
host linked. Reimport is optional. To update the label, export local edits,
enable **Update existing** for templates and leave **Delete missing** off.
Skip dashboard updates to preserve layout customizations.

## 1. Confirm access from the Zabbix server

In **System → Network → Interfaces**, confirm SNMP administrative access on the
management interface. Under **System → Administration → SNMP**, enable queries
for a dedicated read-only SNMPv3 user with authentication and encryption.
Use **SHA-256** and **AES-256** with separate strong passphrases. Restrict
UDP 161 to the Zabbix server at the management network boundary. A notification
destination controls traps. Check query permissions separately.

Use a private terminal on the Zabbix server with Python 3 and Net-SNMP utilities
(`snmpget` and `snmpbulkwalk`, including AES-256 support). Set FAC to the
management DNS name or IPv4 address. Run from the root of the extracted release ZIP or the repository.

```bash
read -r -p 'FAC management name or IPv4 address: ' FAC
set -o pipefail
python3 tools/probe_fortiauthenticator.py "$FAC" --version 3 --ask-v3 | tee fac-v3.json
```

The username and two passphrases are prompted privately. This probe uses only
v3 authPriv SHA-256/AES-256. It rejects weaker options. The JSON omits the
address, credentials, serial number, interface labels and activity counts.
It includes firmware and model details. Keep it local.

Look for **matchesPilot = true**. The full check requires the model and build
above, 35 readable vendor scalars, expected types, resource values in range,
sysName, uptime, six matching state and quality rows, six named interfaces with
64-bit counter pairs and speed coverage, and no column errors. A mismatch exits
nonzero. Inspect the JSON before linking. For a timeout, first run the same
command with `--identity-only`. Verify the user, source address, interface
access, query port and protocol support in both the CLI and the Zabbix server
build. Keep the requested security level. The CLI and server can use different
Net-SNMP libraries.

For optional offline comparison against MIBs downloaded from the VM, use
`python3 tools/probe_fortiauthenticator.py --mib-only --mibs CORE.mib FAC.mib` with
the actual filenames. This compares the selected objects only. The public reference MIB matched all 35 selected vendor objects.
The operator’s device-specific MIB files were unavailable for comparison.

## 2. Run an isolated pilot

1. Preserve the current host and its history. Its FortiGate template already
   writes Name, OS and Serial number A. Disabling an item may leave the field
   assigned. Avoid linking both templates to the same host.
2. In **Data collection → Templates → Import**, select `templates/fortiauthenticator.yaml`.
   Allow creation of the template and its group. Leave **Delete missing** off.
3. Create **FortiAuthenticator testing** in a group excluded from production
   notification actions. Check catch-all actions too. Use the same management
   address on a single SNMP interface with v3, authPriv, SHA256, AES256,
   maximum repetitions 5 and the dedicated credentials. Use the ordinary
   AES256 option tested here. Set **Inventory → Automatic**. Link only
   **FortiAuthenticator VM by SNMP**. Enable monitoring.
4. Zabbix selects the security settings on the host. A template import cannot
   enforce them. Run the SQL below to check each actual item binding.
5. Allow 15 minutes for discovery and rates, and up to an hour for inventory.
   The four raw walks have history disabled. Check their dependent items in
   Latest data. Open **Monitoring → Hosts → Dashboards → FortiAuthenticator VM overview**.

## 3. Verify and tune

```bash
mysql --table zabbix < tools/verify-fortiauthenticator.sql
```

The read-only query assumes standard MySQL/MariaDB Zabbix 7.4 tables and local
numeric history. The first interface report includes the existing host if
named FortiAuthenticator. A CHECK on that legacy host is expected during
migration. The pilot should show the following results at default intervals.

| Check | Expected pilot result |
|---|---|
| Security | PASS, 14 direct SNMP items and zero wrong_security |
| Discovery | 3 rules, 54 discovered items, six rows in each family |
| Health | Zero unsupported, zero pending, no issue rows |
| Fresh numeric data over 15 minutes | 36 fixed, 12 state, 18 traffic, 24 quality |
| Inventory | Automatic, seven linked fields and all seven presence flags set |

Compare CPU, memory and log disk percentages against the appliance UI. The
defaults warn above 90%, 90% and 80% respectively for three samples. Verify
the link speeds reported by the VM before relying on utilization alerts.
The authentication, RADIUS and LDAP five-minute values are rolling counts.
Adding consecutive samples would double-count activity.

* After confirming the baseline, set `{$FACVM.STATE.MIN}`,
  `{$FACVM.TRAFFIC.MIN}` and `{$FACVM.QUALITY.MIN}` to 6 on this host
  if all six interfaces must remain present. Defaults are 1.
* Set `{$FACVM.LINK.ALERT:"port1"}` to 1 only for a required interface,
  substituting its real name. Link-down alerts default to off.
* `{$FACVM.AUTH.FAILURES.WARN}` defaults to 0 (off). Choose a positive
  threshold from normal rolling five-minute failure counts. It fires at or
  above the configured count.

## 4. Cutover and rollback

Validate all pages and compare metrics through a normal activity cycle. For a
history-preserving cutover, keep the old host under a distinct archive name
with monitoring disabled and promote the tested host. Review host-ID-specific
actions, permissions, service dependencies and dashboards before switching.
History remains under the original host ID. To roll back during overlap,
disable the pilot and restore the old host's previous monitoring and actions.
Retire v1/v2c access once every consumer has migrated. Keep a working v3
rollback path after removing legacy access.

## Validation

Zabbix 7.4.14 imported the YAML twice. A synthetic Net-SNMP agent with v3
authPriv SHA-256/AES-256 supplied the VM profile. Lab polling intervals were
accelerated on the test host. All 35 vendor metrics were collected, all seven
inventory fields populated, 54 interface items discovered and zero unsupported
items reported. The optional authentication-failure warning opened and cleared.
The SQL was checked in MariaDB on copied lab rows, including a negative v1
case. The operator confirmed the deployment on 8.0.5 build 0235.

The five pages are System, Authentication, Capacity, Bandwidth and Errors and
discards. The last two draw one graph per discovered interface.
