"""Regression checks for the single FortiGate template. No credentials or SNMP required."""
import csv
import json
import re
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from probe_fortigate import VENDOR, STANDARD

EXPORT = yaml.safe_load((ROOT / "templates/fortigate.yaml").read_text())["zabbix_export"]
GATE, = EXPORT["templates"]
ITEMS = {item["key"]: item for item in GATE["items"]}
RULES = {d["key"].split(".")[1]: d for d in GATE["discovery_rules"]}


def visit(x):
    if isinstance(x, dict):
        yield x
        for child in x.values():
            yield from visit(child)
    elif isinstance(x, list):
        for child in x:
            yield from visit(child)


class GateTemplateTests(unittest.TestCase):
    def test_isolated_identity(self):
        self.assertEqual(EXPORT["version"], "7.4")
        self.assertEqual(GATE["template"], "FortiGate standalone by SNMP")
        self.assertFalse(GATE.get("templates"))
        ids = [v["uuid"] for v in visit(EXPORT) if "uuid" in v]
        self.assertEqual(len(ids), len(set(ids)))
        switch = yaml.safe_load((ROOT / "templates/fortiswitch.yaml").read_text())
        common = set(ids) & {v["uuid"] for v in visit(switch) if "uuid" in v}
        self.assertEqual(common, {EXPORT["template_groups"][0]["uuid"]})
        keys = [v["key"] for v in visit(GATE) if "key" in v and "uuid" in v]
        self.assertTrue(all(k.startswith("fgt.") for k in keys))
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(len(GATE["dashboards"][0]["pages"]), 10)

    def test_master_links(self):
        masters = {key for key, item in ITEMS.items() if item["type"] == "SNMP_AGENT"}
        self.assertEqual(len(masters), 17)
        for obj in visit(GATE):
            if "master_item" in obj:
                self.assertIn(obj["master_item"]["key"], masters)
        for rule in RULES.values():
            for item in rule["item_prototypes"]:
                self.assertEqual(item["master_item"], rule["master_item"])
        for name in masters:
            if name.endswith(".walk"):
                self.assertEqual(ITEMS[name]["history"], "0")

    def test_inventory_links(self):
        expected = {"fgt.name": "NAME", "fgt.version": "OS_FULL", "fgt.serial": "SERIALNO_A",
                    "fgt.inventory.type": "TYPE", "fgt.inventory.vendor": "VENDOR",
                    "fgt.inventory.model": "MODEL", "fgt.inventory.os": "OS"}
        self.assertEqual({k: i["inventory_link"] for k, i in ITEMS.items() if "inventory_link" in i}, expected)
        for key in expected:
            steps = ITEMS[key]["preprocessing"]
            self.assertTrue(all(step.get("error_handler") == "DISCARD_VALUE" for step in steps))
            self.assertFalse(any(step["type"].startswith("DISCARD_UNCHANGED") for step in steps))
        for key in ("fgt.name", "fgt.serial", "fgt.version"):
            step = ITEMS[key]["preprocessing"][-1]
            self.assertEqual(step["type"], "MATCHES_REGEX")
            self.assertIsNone(re.search(step["parameters"][0], "  "))

    def test_inventory_derived_values(self):
        def derive(key, value):
            step, = ITEMS["fgt.inventory." + key]["preprocessing"]
            self.assertEqual(step["type"], "REGEX")
            pattern, replacement = step["parameters"]
            match = re.search(pattern, value)
            return match.expand(replacement) if match else None

        for oid in (VENDOR["fgt90g"][0], "." + VENDOR["fgt90g"][0], "FORTINET-FORTIGATE-MIB::fgt90g"):
            self.assertEqual(derive("model", oid), "FortiGate 90G")
            self.assertEqual(derive("type", oid), "Firewall")
            self.assertEqual(derive("vendor", oid), "Fortinet")
        self.assertIsNone(derive("model", "1.3.6.1.4.1.12356.101.1.943"))
        for key in ("type", "vendor", "model"):
            self.assertIsNone(derive(key, "1.3.6.1.4.1.12356.106.1.1102"))
        self.assertEqual(derive("os", "v7.6.9,build0000"), "FortiOS 7.6.9")
        self.assertIsNone(derive("os", "unknown"))

    def test_oid_coverage(self):
        body = json.dumps(EXPORT)
        for name, (root, _) in VENDOR.items():
            if name != "fgt90g":
                self.assertIn(root, body, name)
        traffic = ITEMS["fgt.traffic.walk"]["snmp_oid"]
        for col in ("ifHCInOctets", "ifHCOutOctets", "ifHighSpeed"):
            self.assertIn(STANDARD[col], traffic)
        for col in ("ifInOctets", "ifOutOctets"):
            self.assertNotIn(STANDARD[col], traffic)

    def test_legacy_crosswalk(self):
        with (ROOT / "docs/fortigate-oid-comparison.csv").open(newline="") as source:
            rows = list(csv.DictReader(source))
        self.assertEqual(len(rows), 199)
        self.assertEqual(len({r["base_oid"] for r in rows}), len(rows))
        legacy = [r for r in rows if r["mbdraks_2_1_0"] == "yes"]
        current = [r for r in rows if r["pilot_0_2_0"] == "yes"]
        self.assertEqual((len(legacy), len(current)), (164, 100))
        self.assertEqual(sum(r["target_access"] == "not-accessible" for r in legacy), 5)
        self.assertFalse(any(r["target_access"] == "not-accessible" for r in current))
        self.assertEqual({r["object"]: r["base_oid"] for r in current if r["target_access"]},
                         {k: v[0] for k, v in VENDOR.items() if k != "fgt90g"})

    def test_optional_features(self):
        macros = {m["macro"]: m["value"] for m in GATE["macros"]}
        for key in ("SDWAN", "SENSORS", "CONTRACTS", "DISK", "IPSEC", "AV", "IPS"):
            self.assertEqual(macros["{$FGT." + key + ".MIN}"], "0")
        for key in ("LINK", "IPSEC"):
            self.assertEqual(macros["{$FGT." + key + ".ALERT}"], "0")
        states = next(m for m in GATE["valuemaps"] if m["name"] == "SD-WAN health")
        self.assertEqual({m["value"]: m["newvalue"] for m in states["mappings"]},
                         {"0": "Alive", "1": "Dead", "2": "Unavailable"})
        items = {v["key"].split(".")[2].split("[")[0]: v for v in RULES["sdwan"]["item_prototypes"]}
        for k in ("in", "out"):
            self.assertEqual([p["type"] for p in items[k]["preprocessing"]], ["SNMP_WALK_VALUE", "MULTIPLIER"])
            self.assertEqual(items[k]["preprocessing"][-1]["parameters"], ["1000"])

    @unittest.skipUnless(shutil.which("node"), "JavaScript checks require Node.js")
    def test_preprocessing(self):
        def run(js, values):
            code = "const f=function(value){" + js + "};console.log(JSON.stringify(" + json.dumps(values) + ".map(f)))"
            return json.loads(subprocess.check_output(["node", "-e", code], text=True))

        for proto in RULES["sdwan"]["item_prototypes"]:
            if any(k in proto["key"] for k in (".latency[", ".jitter[", ".loss[")):
                loss = ".loss[" in proto["key"]
                js = proto["preprocessing"][-1]["parameters"][0]
                self.assertEqual(run(js, ["0", "2.5", "1.5%" if loss else "1.5 ms", "N/A", "", "-1", "101"]),
                                 [0, 2.5, 1.5, None, None, None, None if loss else 101])
        for name in RULES.keys() - {"state", "traffic", "quality", "disk"}:
            js = RULES[name]["preprocessing"][1]["parameters"][0]
            empty = json.dumps([{"{#SNMPINDEX}": "0", "{#KEEP}": "1", "{#ANCHOR}": "1"}])
            self.assertEqual(run(js, [empty]), ["[]"])
        js = RULES["disk"]["preprocessing"][1]["parameters"][0]
        rows = [json.dumps([{"{#SNMPINDEX}": "0", "{#C0}": c, "{#C1}": "0"}]) for c in ("0", "300")]
        self.assertEqual([len(json.loads(r)) for r in run(js, rows)], [0, 1])
        js = RULES["sdwan"]["preprocessing"][1]["parameters"][0]
        row = {"{#SNMPINDEX}": "42", "{#C0}": "check", "{#C1}": "wan", "{#C2}": "8", "{#C3}": "2"}
        self.assertEqual(json.loads(run(js, [json.dumps([row])])[0])[0]["{#SNMPINDEX}"], "42")

        js = RULES["voice"]["preprocessing"][1]["parameters"][0]
        scores = [json.dumps([{**row, "{#C3}": v}]) for v in ("0", "1", "4.35", "5", "6", "N/A")]
        self.assertEqual([len(json.loads(r)) for r in run(js, scores)], [0, 1, 1, 1, 0, 0])
        js = RULES["packet"]["preprocessing"][1]["parameters"][0]
        row = {"{#SNMPINDEX}": "7", "{#C0}": ".1.3.6.1.4.1.12356.101.4.4.3.12",
               "{#C1}": "0", "{#C2}": "167"}
        self.assertEqual(json.loads(run(js, [json.dumps([row])])[0])[0]["{#LABEL}"], "NP7Lite #7")
