# Testing the FortiSwitch template

## Inventory upgrade in 1.1.0

Zabbix 7.4.14 imported both the FortiSwitch 1.1.0 and FortiGate 0.3.0 YAML files twice on a clean PostgreSQL lab database and again on an existing installation. Four simulated switches upgraded in place from 1.0.0. Each retained its uptime item ID, 11 discovery rules and existing discovery counts. Each had 15 scheduled SNMP items and zero unsupported items at the check. The accelerated loopback test used SNMPv2c.

| Synthetic profile | Serial sources offered | Inventory result |
|---|---|---|
| 110G-FPOE | Both | Seven fields, switch-specific serial selected |
| 124F | CORE only | Seven fields, fallback selected |
| 124F-POE | Switch only | Seven fields, switch-specific serial selected |
| Unknown switch without sysName | Neither | Type, Vendor and both OS fields populated. Model, Name and serial stayed empty |

The new inventory links still require validation on physical switches. The earlier acceptance below covers the monitoring logic in its stated version.

## Field acceptance for 1.0.0

The operator approved the single template on three directly polled switches with SNMPv2c and Zabbix 7.4.14. The deployment covered the 110G PoE, 124F and 124F PoE models. The operator reported no template errors in the Zabbix UI or server log. This is a field report for these devices. Validate other firmware, models and SNMP views separately.

The 1.0.0 YAML differs from 0.2.0 only in the template vendor version. The lab results below describe the same monitoring logic.

## What was measured for 0.2.0

A clean Zabbix 7.4.14 PostgreSQL lab imported and reimported the YAML through the Zabbix frontend configuration importer. The server polled a synthetic SNMPv2c agent on loopback with max repetitions 5. Every host linked just **FortiSwitch by SNMP**. The same template was also imported twice over a 0.1.0 installation with the six old add-ons unused. In a separate upgrade with the core linked to a host, the host retained its link and the same `fsw.uptime` item ID after the update and removal of the unused add-ons.

| Result | Core-only agent | Full agent, one traffic row incomplete |
|---|---:|---:|
| Polling interval | 5s lab interval | 5s lab interval |
| Complete state / traffic / quality | 5 / 5 / 5 | 5 / 4 / 5 |
| Discovered items | 45 | 73 |
| Discovered graphs | 10 | 11 |
| Unsupported items and rules at check | 0 | 0 |
| Memory utilization | 25% | 25% |
| Receive / transmit | ≈1 / 2 Mbit/s | ≈1 / 2 Mbit/s |

The full fixture yielded 3 PSE port rows, 2 power groups, 3 sensors, 2 fan/PSU rows, 1 STP row and 1 static VLAN. Normalized readings were 36.5 °C, −3 °C and 1800 RPM. An expected port-down event and PSE fault opened and recovered after clearing the fault file. The probe correctly distinguished a core-only agent from the full agent with a missing Counter64 row.

Extra profiles exercised model-specific PoE suppression, sensor type Other, missing tables and explicit SNMP exception values. This verifies a simulated workload at accelerated polling intervals. It does not certify physical models, SNMPv3 transport, dashboard rendering, real device units, all trigger paths, long-term stability or a particular device's SNMP view. Hourly checks require a longer soak. Test each model and firmware before deployment.

## Repeat the offline checks

Use a virtual environment with Python 3.10+ and run from the project root.

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r tests/requirements.txt
python3 -m unittest discover -s tests -v
```

These tests check template identity and keys, master references, probe alignment, sparse table membership, optional table handling, rate math and default alert settings. An actual Zabbix import is a separate step.

## Repeat the end-to-end checks

Use an isolated Zabbix 7.4 test instance. The simulator listens only on 127.0.0.1. Run it in the Zabbix server's network namespace. The string `fixture` is part of the simulator's test protocol. Never reuse it on a real device.

```sh
python3 tests/agent.py --sparse --fault-file lab-fault
```

1. In another terminal run `python3 tools/probe.py 127.0.0.1:22161 --ask-community`. Enter `fixture`. Confirm traffic has 4 complete rows while state and quality each have 5.
2. Import `templates/fortiswitch.yaml` twice, leaving **Delete missing** off. Create host `lab-fsw` with an SNMPv2c interface on `127.0.0.1`, port `22161`, community `fixture`, max repetitions 5. Link **FortiSwitch by SNMP**. Set host macro `{$FSW.LINK.ALERT:"port1"}` to `1`. Keep test notifications isolated.
3. Allow time for discovery and at least three readings. At normal intervals allow 15 minutes or more for slower checks. Check **Latest data**, **Problems** and the dashboard. Verify traffic is omitted for index 100 while the status item still exists.
4. Create an empty file named `lab-fault` in the simulator's working directory using `touch lab-fault` in that directory. Wait for link and PSE alarms. Rename the file to `lab-fault.off` to clear the simulated faults and check both recoveries.
5. For a second profile run `python3 tests/agent.py --core --port 22163`, create host `lab-core` on port 22163 and link **FortiSwitch by SNMP** only. The probe should show all optional groups unavailable. Check five complete traffic rows and zero optional row counts. Confirm no extra template links are present.
6. Optionally run [check_lab.sql](../tests/check_lab.sql) with read-only access to the isolated test database. Flags 0, 1, 2, 4 mean ordinary items, rules, prototypes and discovered items. The report uses the entire fixture history, so use a fresh database for comparable results.

The simulator is a minimal fixture for this test suite. It implements a small subset of SNMPv2c, uses synthetic object identifiers and never queries a real switch. Stop it with Ctrl+C.
