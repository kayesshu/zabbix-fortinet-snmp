"""Regression checks for the single FortiGate template. No credentials or SNMP required."""
import json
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
        self.assertEqual(len(GATE["dashboards"][0]["pages"]), 8)

    def test_master_links(self):
        masters = {key for key, item in ITEMS.items() if item["type"] == "SNMP_AGENT"}
        self.assertEqual(len(masters), 14)
        for obj in visit(GATE):
            if "master_item" in obj:
                self.assertIn(obj["master_item"]["key"], masters)
        for rule in RULES.values():
            for item in rule["item_prototypes"]:
                self.assertEqual(item["master_item"], rule["master_item"])
        for name in masters:
            if name.endswith(".walk"):
                self.assertEqual(ITEMS[name]["history"], "0")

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
        for name in ("ipsec", "sdwan", "sensors", "av", "ips", "contracts"):
            js = RULES[name]["preprocessing"][1]["parameters"][0]
            empty = json.dumps([{"{#SNMPINDEX}": "0", "{#ANCHOR}": "1"}])
            self.assertEqual(run(js, [empty]), ["[]"])
        js = RULES["disk"]["preprocessing"][1]["parameters"][0]
        rows = [json.dumps([{"{#SNMPINDEX}": "0", "{#C0}": c, "{#C1}": "0"}]) for c in ("0", "300")]
        self.assertEqual([len(json.loads(r)) for r in run(js, rows)], [0, 1])
        js = RULES["sdwan"]["preprocessing"][1]["parameters"][0]
        row = {"{#SNMPINDEX}": "42", "{#C0}": "check", "{#C1}": "wan", "{#C2}": "8", "{#C3}": "2"}
        self.assertEqual(json.loads(run(js, [json.dumps([row])])[0])[0]["{#SNMPINDEX}"], "42")
