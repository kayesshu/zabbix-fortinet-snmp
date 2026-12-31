"""FortiExtender profile, sanitization and Net-SNMP checks using synthetic data."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import yaml
import agent
from agent import oid, v

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import probe_fortiextender as ext

YAML = ROOT / "templates/fortiextender.yaml"
T, = yaml.safe_load(YAML.read_text())["zabbix_export"]["templates"]
base_rows = agent.data


def fixture(elapsed, sparse=False, fault=False, core=False):
    rows = {k: val for k, val in base_rows(elapsed, core=True).items() if k[:6] == (1, 3, 6, 1, 2, 1)}
    # Deliberately use a synthetic suffix. The reference does not define the 101G.
    rows[oid(ext.ID)] = v.ObjectIdentifier(oid(ext.FEX + ".200.9999"))
    rows[oid("1.3.6.1.2.1.1.5.0")] = v.OctetString("PRIVATE_HOST")
    if sparse:
        # Match 101G column coverage with synthetic values. The core-only case omits one label.
        rows = {k: val for k, val in rows.items() if k[:7] == oid("1.3.6.1.2.1.1")}
        rows[oid(ext.ID)] = v.ObjectIdentifier(oid(ext.FEX + ".200.1013"))
        for index in range(1, 10):
            def put(name, value):
                rows[oid(ext.STANDARD[name] + "." + str(index))] = value
            if not core or index < 9:
                put("ifDescr", v.OctetString("PRIVATE_PORT" + str(index)))
            for key in ext.GROUPS["state"]:
                put(key, v.Integer(1))
            for key in ext.GROUPS["quality"]:
                put(key, v.Counter32(0))
            if not core:
                put("ifInOctets", v.Counter32(int(elapsed * 125000) % (2**32)))
                put("ifOutOctets", v.Counter32(int(elapsed * 250000) % (2**32)))
                put("ifSpeed", v.Gauge32(1000000000))
    if core:
        return rows
    values = {"fextInfoModel": "FortiExtender", "fextInfoImage": "FXE11G-v7.6.5-build520",
              "fextInfoCPUUsage": 11, "fextInfoMemUsage": 39, "fextInfoUptime": "2 days"}
    for name, (root, kind) in ext.SCALARS.items():
        if sparse and name == "fnSysSerial":
            continue
        constructor = v.Integer if kind == "Integer32" else v.OctetString
        rows[oid(root + ".0")] = constructor(values.get(name, "PRIVATE_VALUE"))
    for idx in (("3",) if sparse else ("3", "7")):
        stats = {"RSSI": "-71 dBm", "RSRP": "-97", "RSRQ": "-12.3 dB", "SINR": "n/a" if idx == "7" else "16.2 dB",
                 "Temperature": "35 C", "ConnectStatus": "connected", "ReconnectCount": 4}
        if sparse:
            stats.update(Temperature="35", RSSI="-73", SINR="15", RSRQ="-12", SignalStrength="75")
        for name, arc in ext.RADIO.items():
            raw = stats.get(name, "PRIVATE_LABEL")
            rows[oid(ext.MODEM + "." + str(arc) + "." + idx)] = (
                v.Integer(raw) if isinstance(raw, int) else v.OctetString(raw))
    for name, arc in ext.DATA.items():
        rows[oid(ext.USAGE + "." + str(arc) + ".9")] = (
            v.Integer(42) if arc in (3, 6, 8) else v.OctetString("12.5%" if arc == 7 else "PRIVATE_USAGE"))
    return rows


class ExtenderTests(unittest.TestCase):
    def test_isolation(self):
        self.assertEqual(T["template"], "FortiExtender by SNMP")
        masters = {i["key"] for i in T["items"] if i["type"] == "SNMP_AGENT"}
        self.assertEqual(len(masters), 13)
        self.assertEqual(len(T["discovery_rules"]), 5)
        self.assertEqual({i.get("inventory_link") for i in T["items"] if "inventory_link" in i},
                         {"NAME", "TYPE", "VENDOR", "OS", "OS_FULL", "SERIALNO_A", "MODEL"})
        for obj in T["items"] + T["discovery_rules"] + [
                p for d in T["discovery_rules"] for p in d["item_prototypes"]]:
            self.assertTrue(obj["key"].startswith("fex."))
            if "master_item" in obj:
                self.assertIn(obj["master_item"]["key"], masters)
        self.assertFalse(any(s in YAML.read_text() for s in ("fgt.", "fsw.", "FortiGate", "FortiSwitch")))

    def test_101g_discovery_counts(self):
        rows = {"state": 9, "quality": 9, "traffic": 9, "modem": 1, "usage": 1}
        counts = {rule["key"].split(".")[1]: len(rule["item_prototypes"])
                  for rule in T["discovery_rules"]}
        self.assertEqual(counts, {"state": 2, "quality": 4, "traffic": 3, "modem": 15, "usage": 5})
        self.assertEqual(sum(rows[k] * counts[k] for k in rows), 101)
        macros = {m["macro"]: m["value"] for m in T["macros"]}
        self.assertEqual(macros["{$FEX.TRAFFIC.INTERVAL}"], "15s")

    def test_modem_roots(self):
        allowed = {2, 7, 16, 22, 23, 26, 27, 28, 29, 30, 32, 33, 35, 37, 38, 39}
        self.assertEqual(set(ext.RADIO.values()), allowed)
        self.assertEqual(set(ext.DATA.values()), {2, 3, 6, 7, 8, 9})
        self.assertEqual(len(T["dashboards"][0]["pages"]), 4)
        masters = {i["key"]: i for i in T["items"] if i["type"] == "SNMP_AGENT"}
        for item in masters.values():
            self.assertLessEqual(len(item["snmp_oid"]), 512)
        for group, base, columns in (("modem", ext.MODEM, allowed),
                                     ("usage", ext.USAGE, set(ext.DATA.values()))):
            walk = masters["fex." + group + ".walk"]
            self.assertEqual(walk["history"], "0")
            self.assertEqual(walk["snmp_oid"], "walk[" + base + ".2]")
            rule = next(d for d in T["discovery_rules"] if d["key"] == "fex." + group + ".discovery")
            self.assertEqual(rule["master_item"]["key"], walk["key"])
            self.assertEqual(rule["preprocessing"][0]["parameters"][1], base + ".2")
            expected = {"get[" + base + "." + str(n) + ".{#SNMPINDEX}]" for n in columns - {2}}
            self.assertEqual({i["snmp_oid"] for i in rule["item_prototypes"]}, expected)
            for proto in rule["item_prototypes"]:
                self.assertEqual(proto["type"], "SNMP_AGENT")
                self.assertNotIn("master_item", proto)
                self.assertIn(proto["delay"], ["1m", "2m", "5m"])

    def test_inventory_scalar_gets(self):
        items = {i["key"]: i for i in T["items"]}
        self.assertNotIn("fex.details.walk", items)
        self.assertNotIn("fex.inventory.walk", items)
        self.assertEqual(items["fex.name"]["snmp_oid"], "get[1.3.6.1.2.1.1.5.0]")
        for key, name in (("serial", "fextInfoSN"), ("inventory.image", "fextInfoImage"),
                          ("inventory.model", "fextInfoModel"), ("firmware", "fextInfoVERSION")):
            item = items["fex." + key]
            self.assertEqual(item["snmp_oid"], "get[" + ext.SCALARS[name][0] + ".0]")
            self.assertEqual(item["delay"], "1h")
        for key in ("fex.version", "fex.inventory.os"):
            self.assertEqual(items[key]["master_item"]["key"], "fex.inventory.image")

    @unittest.skipUnless(shutil.which("node"), "JavaScript checks require Node.js")
    def test_discovery_fallbacks(self):
        def discover(group, rows):
            d = next(d for d in T["discovery_rules"] if d["key"] == "fex." + group + ".discovery")
            counter = next(i for i in T["items"] if i["key"] == "fex." + group + ".rows")
            js = d["preprocessing"][1]["parameters"][0]
            count = counter["preprocessing"][1]["parameters"][0]
            self.assertEqual(d["preprocessing"][0], counter["preprocessing"][0])
            self.assertEqual(js.replace("JSON.stringify(rows)", "rows.length"), count)
            code = "const run = function(value) {" + js + "}; console.log(run(JSON.stringify(" + json.dumps(rows) + ")));"
            return json.loads(subprocess.check_output(["node", "-e", code], text=True))

        states = [{"{#SNMPINDEX}": str(i), "{#IFADMINSTATUS}": "1", "{#IFOPERSTATUS}": "2"}
                  for i in range(1, 10)]
        states[0]["{#IFDESCR}"] = "description"
        states[1].update({"{#IFNAME}": "name", "{#IFDESCR}": "other"})
        found = discover("state", states + [{"{#SNMPINDEX}": "10", "{#IFADMINSTATUS}": "1"}])
        self.assertEqual(len(found), 9)
        self.assertEqual([r["{#LABEL}"] for r in found[:3]], ["description", "name", "ifIndex 3"])
        low = {"{#IFINOCTETS}": "0", "{#IFOUTOCTETS}": "14", "{#IFSPEED}": "1000000000"}
        high = {"{#IFHCINOCTETS}": "10000000000000000", "{#IFHCOUTOCTETS}": "4", "{#IFHIGHSPEED}": "1000"}
        found = discover("traffic", [dict(states[0], **low), {**states[1], **low, **high},
                                     {**states[2], "{#IFHCINOCTETS}": "21", "{#IFOUTOCTETS}": "44"},
                                     {**states[3], "{#IFINOCTETS}": "1", "{#IFOUTOCTETS}": "2"}])
        self.assertEqual([r["{#WIDTH}"] for r in found], ["32", "64", "32"])
        self.assertEqual([r["{#SCALE}"] for r in found], ["1", "1000000", "1"])
        self.assertEqual(found[0]["{#RXOID}"], ext.STANDARD["ifInOctets"])
        self.assertEqual(found[1]["{#TXOID}"], ext.STANDARD["ifHCOutOctets"])
        self.assertEqual(discover("traffic", states), [])

    def test_utilization_policy(self):
        # Exercise the actual trigger's boolean logic with synthetic history function results.
        import re
        import sqlite3
        from contextlib import closing

        rule, = [r for r in T["discovery_rules"] if r["key"] == "fex.traffic.discovery"]
        trigger, = rule["trigger_prototypes"]
        macros = {m["macro"]: m["value"] for m in T["macros"]}
        pattern, = [k.split('"')[1] for k, v in macros.items()
                    if k.startswith('{$FEX.UTIL.ALERT:regex:') and v == "0"]
        self.assertEqual(macros["{$FEX.UTIL.ALERT}"], "1")
        self.assertEqual(macros["{$FEX.UTIL.RX.BPS}"], "0")
        self.assertEqual(macros["{$FEX.UTIL.TX.BPS}"], "0")

        def fires(label, speed=1000, rx=1455, tx=1762, enabled=None,
                  down=0, up=0, samples=3, stale=0):
            if enabled is None:
                enabled = 0 if re.search(pattern, label) else 1
            sql = trigger["expression"].replace("{$FEX.UTIL.WARN}", macros["{$FEX.UTIL.WARN}"])
            for suffix, value in (("ALERT", enabled), ("RX.BPS", down), ("TX.BPS", up)):
                sql = sql.replace('{$FEX.UTIL.' + suffix + ':"{#LABEL}"}', str(value))
            for metric, minimum in (("rx", rx), ("tx", tx), ("speed", speed)):
                path = "/FortiExtender by SNMP/fex.traffic." + metric + "[{#SNMPINDEX}]"
                window = "3m" if metric == "speed" else "5m"
                sql = sql.replace(f"nodata({path},{window})", str(stale))
                sql = sql.replace(f"last({path})", str(speed))
                sql = sql.replace(f"min({path},#3)", str(minimum))
                sql = sql.replace(f"count({path},#3)", str(samples))
            with closing(sqlite3.connect(":memory:")) as db:
                return db.execute("SELECT " + sql).fetchone()[0]

        self.assertFalse(fires("lte1"))
        self.assertFalse(fires("LTE12"))
        self.assertTrue(fires("port1"))
        self.assertFalse(fires("port1", enabled=0))
        self.assertFalse(fires("port1", samples=2))
        self.assertFalse(fires("port1", stale=1))
        self.assertFalse(fires("port1", speed=0))
        self.assertFalse(fires("port1", rx=900, tx=900))
        self.assertTrue(fires("port1", rx=901, tx=0))
        self.assertTrue(fires("port1", rx=0, tx=901))
        self.assertFalse(fires("lte1", enabled=1, down=100000))
        self.assertTrue(fires("lte1", enabled=1, down=1500))
        self.assertTrue(fires("lte1", enabled=1, down=100000, up=1800))
        self.assertFalse(fires("lte1", enabled=1, down=100000, up=50000))

    def test_traffic_pairs(self):
        data = {"ifHCInOctets": {"1": "Counter64: 0", "2": "Counter64: 4"},
                "ifHCOutOctets": {"1": "Counter64: 1"},
                "ifInOctets": {"1": "Counter32: 1", "3": "Counter32: 6"},
                "ifOutOctets": {"1": "Counter32: 3", "2": "Counter32: 2", "3": "Counter32: 6"}}
        summary = ext.interface_coverage(data)
        self.assertEqual([summary[k] for k in ("traffic", "counter64", "counter32")], [2, 1, 1])

    def test_interfaces_only(self):
        args = SimpleNamespace(version="2c", audit=None, repetitions=5, identity_only=False,
                               interfaces_only=True)
        def read(args, oids, bulk=False):
            oid = oids[0]
            if oid == ext.U:
                return "ok", {oid: "10"}
            if oid == ext.ID:
                return "ok", {oid: "OID: ." + ext.FEX + ".200.1013"}
            self.assertTrue(bulk)
            self.assertIn(oid, ext.STANDARD.values())
            return "noSuchObject", {}

        with patch.object(ext, "read", side_effect=read) as mock:
            report = ext.inventory(args)
        self.assertEqual(mock.call_count, 2 + len(ext.STANDARD))
        self.assertEqual(report["probeVersion"], ext.PROBE_VERSION)
        self.assertIn("ifInOctets", report["columnIssues"])
        self.assertEqual(report["interfaces"]["traffic"], 0)
        self.assertFalse(report["trafficCandidate"])
        self.assertNotIn("groups", report)

    def test_wrong_device(self):
        args = SimpleNamespace(version="2c", audit=None, repetitions=5)
        with patch.object(ext, "read", side_effect=[("ok", {ext.U: "10"}), ("ok", {ext.ID: "OID: .1.3.6.1.4.1.12356.101.1.942"})]) as call:
            result = ext.inventory(args)
        self.assertIn("stop", result)
        self.assertEqual(call.call_count, 2)

    def test_mib_mismatch(self):
        core = "FORTINET-CORE-MIB DEFINITIONS ::= BEGIN\nfortinet MODULE-IDENTITY ::= { enterprises 12356 }"
        mib = ("FORTINET-FORTIEXTENDER-MIB DEFINITIONS ::= BEGIN\n"
               " fnFortiExtenderMib MODULE-IDENTITY ::= {fortinet 121}\n"
               " info OBJECT IDENTIFIER ::= {fnFortiExtenderMib 21}\n"
               " sys OBJECT IDENTIFIER ::= {info 1}\n"
               " status OBJECT-IDENTITY ::= {sys 2}\n"
               " fextInfoCPUUsage OBJECT-TYPE SYNTAX Integer32 MAX-ACCESS read-only ::= {status 1}\n")
        key = "fextInfoCPUUsage"
        self.assertNotIn(key, ext.audit_mibs(core, mib)["differences"])
        for src, dst, error in (("read-only", "not-accessible", "accessMismatch"),
                                ("Integer32", "Counter32", "syntaxMismatch"), ("status 1", "status 3", "oidMismatch")):
            self.assertEqual(ext.audit_mibs(core, mib.replace(src, dst))["differences"][key], error)

    @unittest.skipUnless(shutil.which("snmpget") and shutil.which("snmpbulkwalk"), "Install Net-SNMP")
    def test_loopback(self):
        for args, count, radio in (([], 5, 2), (["--sparse"], 9, 1), (["--sparse", "--core"], 9, 0)):
            with self.subTest(args=args):
                self.run_loopback(args, count, radio)

    def run_loopback(self, args, count, radio):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = str(sock.getsockname()[1])
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "snmp.conf").write_text("defCommunity fixture\n")
            proc = subprocess.Popen([sys.executable, __file__, "--port", port, *args])
            try:
                time.sleep(0.9)
                result = subprocess.run([sys.executable, str(ROOT / "tools/probe_fortiextender.py"),
                                         "127.0.0.1:" + port, "--timeout", "1", "--retries", "0"],
                                        capture_output=True, env=dict(os.environ, SNMPCONFPATH=d), text=True, timeout=45)
                compact = subprocess.run([sys.executable, str(ROOT / "tools/probe_fortiextender.py"),
                                          "127.0.0.1:" + port, "--version", "2c", "--interfaces-only"],
                                         capture_output=True, env=dict(os.environ, SNMPCONFPATH=d), text=True, timeout=45)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        out = json.loads(result.stdout)
        self.assertTrue(out["coreCandidate"])
        self.assertEqual(compact.returncode, 0, compact.stdout + compact.stderr)
        short = json.loads(compact.stdout)
        self.assertTrue(short["interfacesOnly"])
        self.assertEqual(short["interfaces"], out["interfaces"])
        self.assertNotIn("PRIVATE_", compact.stdout)
        self.assertNotIn("firmwareVersion", short)
        summary = out["interfaces"]
        self.assertEqual(summary["stateAndQuality"], count)
        self.assertEqual(summary["counter64"], 0 if args else count)
        self.assertEqual(summary["counter32"], count if radio == 1 else 0)
        self.assertEqual(summary["stateWithoutTraffic"], 0 if radio else count)
        self.assertEqual(out["trafficCandidate"], bool(radio))
        self.assertNotIn("PRIVATE_", result.stdout)
        if radio == 1:
            self.assertEqual(summary["stateLabels"], {"ifName": 0, "ifDescr": 9, "ifIndex": 0})
            self.assertEqual(summary["trafficWithoutSpeed"], 0)
            self.assertEqual(set(short["columnIssues"]), {"ifName", "ifHCInOctets", "ifHCOutOctets", "ifHighSpeed"})
        elif args:
            self.assertEqual(summary["stateLabels"], {"ifName": 0, "ifDescr": 8, "ifIndex": 1})
        if not radio:
            return
        self.assertTrue(out["model101G"])
        self.assertEqual(out["firmwareVersion"], "7.6.5")
        self.assertEqual(out["firmwareBuild"], "520")
        self.assertEqual(out["groups"]["radio"]["complete"], radio)
        self.assertEqual(out["groups"]["usage"]["complete"], 1)
        self.assertEqual(out["measurementFormats"]["fextInfoModemStatusSINR"], ["db", "missing"] if not args else ["numeric"])
        for secret in ("127.0.0.1", "PRIVATE_", "fixture", "port100", "-71 dBm"):
            self.assertNotIn(secret, result.stdout + result.stderr)


if __name__ == "__main__":
    if "--port" in sys.argv:
        agent.data = fixture
        agent.main()
    else:
        unittest.main()
