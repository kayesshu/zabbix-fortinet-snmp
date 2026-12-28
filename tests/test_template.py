"""Offline checks for the public YAML, optional tables and SNMP fixture."""

import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
import yaml
from agent import data, oid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from probe import INVENTORY, MODELS, TABLES

EXPORT = yaml.safe_load((ROOT / "templates/fortiswitch.yaml").read_text())["zabbix_export"]
TEMPLATES = EXPORT["templates"]


def recurse(obj):
    if isinstance(obj, dict):
        yield obj
        for child in obj.values():
            yield from recurse(child)
    elif isinstance(obj, list):
        for child in obj:
            yield from recurse(child)


class SwitchTests(unittest.TestCase):
    def test_namespace(self):
        self.assertEqual(EXPORT["version"], "7.4")
        self.assertEqual(len(TEMPLATES), 1)
        uuids = [d["uuid"] for d in recurse(EXPORT) if "uuid" in d]
        self.assertEqual(len(uuids), len(set(uuids)))
        for u in uuids:
            self.assertRegex(u, r"^[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}$")
        keys = [x["key"] for x in recurse(EXPORT) if "key" in x and "uuid" in x]
        self.assertTrue(all(k.startswith("fsw.") for k in keys))
        self.assertEqual(len(keys), len(set(keys)))

    def test_masters_and_profiles(self):
        groups = {}
        for template in TEMPLATES:
            masters = {i["key"]: i for i in template["items"] if i["type"] == "SNMP_AGENT"}
            for i in recurse(template):
                if "master_item" in i:
                    self.assertIn(i["master_item"]["key"], masters)
            for k, item in masters.items():
                target = item["snmp_oid"]
                self.assertRegex(target, r"^(walk|get)\[[0-9.,]+\]$")
                if target.startswith("walk"):
                    self.assertEqual(item["history"], "0")
                    columns = target[5:-1].split(",")
                    group = k.split(".")[1]
                    if group not in ("mem", "state", "traffic", "quality"):
                        self.assertEqual(columns.pop(0), "1.3.6.1.2.1.1.2")
                    if group == "inventory":
                        self.assertEqual(columns, list(INVENTORY.values()))
                        self.assertEqual(item["delay"], "1h")
                        continue
                    groups[group] = columns
                for s in target.split("[")[1][:-1].split(","):
                    self.assertTrue(s.startswith(("1.3.6.1.2.1.", "1.3.6.1.4.1.12356.106.4.1.")))
        self.assertEqual(groups, TABLES)

    def test_inventory_fields(self):
        items = {i["key"]: i for i in TEMPLATES[0]["items"]}
        links = {k: i["inventory_link"] for k, i in items.items() if "inventory_link" in i}
        self.assertEqual(links, {"fsw.name": "NAME", "fsw.serial": "SERIALNO_A",
                                 "fsw.version": "OS_FULL", "fsw.inventory.os": "OS",
                                 "fsw.inventory.vendor": "VENDOR", "fsw.inventory.model": "MODEL",
                                 "fsw.inventory.type": "TYPE"})
        self.assertEqual(len(items), 33)
        self.assertEqual(sum(i["type"] == "SNMP_AGENT" for i in items.values()), 15)
        self.assertEqual(items["fsw.name"]["preprocessing"][0]["parameters"][0], INVENTORY["sysName"] + ".0")
        serial = items["fsw.serial"]["preprocessing"][0]["parameters"]
        self.assertEqual(serial[1:6:3], [INVENTORY["fsSysSerial"], INVENTORY["fnSysSerial"]])
        for key in links:
            self.assertTrue(all(step.get("error_handler") == "DISCARD_VALUE"
                                for step in items[key]["preprocessing"]))
        os_pattern, output = items["fsw.inventory.os"]["preprocessing"][0]["parameters"]
        self.assertEqual(re.search(os_pattern, "FortiSwitch-124F v7.4.6,build0001").expand(output),
                         "FortiSwitchOS 7.4.6")
        self.assertIsNone(re.search(os_pattern, "unknown"))
        for key in ("fsw.inventory.type", "fsw.inventory.vendor"):
            pattern = items[key]["preprocessing"][0]["parameters"][0]
            self.assertTrue(all(re.match(pattern, oid) for oid in MODELS))
            self.assertIsNone(re.match(pattern, "1.3.6.1.4.1.12356.101.1.942"))

    @unittest.skipUnless(shutil.which("node"), "JavaScript checks require Node.js")
    def test_inventory_mapping(self):
        items = {i["key"]: i for i in TEMPLATES[0]["items"]}

        def run(key, inputs):
            js = items[key]["preprocessing"][-1]["parameters"][0]
            code = "const f=function(value){" + js + "};console.log(JSON.stringify(" + json.dumps(inputs) + ".map(f)))"
            return json.loads(subprocess.check_output(["node", "-e", code], text=True))

        labels = ["FortiSwitch 110G-FPOE", "FortiSwitch 124F", "FortiSwitch 124F-POE"]
        for branch in ("1", "5"):
            values = [".1.3.6.1.4.1.12356.106." + branch + "." + suffix
                      for suffix in ("1102", "12410", "12411")]
            self.assertEqual(run("fsw.inventory.model", values), labels)
        symbols = ["sm10gf", "s124fn", "FORTINET-FORTISWITCH-MIB::s124fp"]
        self.assertEqual(run("fsw.inventory.model", symbols), labels)
        self.assertEqual(run("fsw.inventory.model", ["1.3.6.1.4.1.12356.106.1.9999",
                                                      "1.3.6.1.4.1.12356.101.1.1102"]), [None, None])
        cases = [{"{#FS}": "switch", "{#CORE}": "core"}, {"{#CORE}": "core"},
                 {"{#FS}": "N/A", "{#CORE}": "core"}, {"{#KEEP}": "oid"}, {"{#FS}": "  "}]
        rows = [json.dumps([{"{#SNMPINDEX}": "0", **case}]) for case in cases]
        rows.append(json.dumps([{"{#SNMPINDEX}": "1", "{#FS}": "wrong instance"}]))
        self.assertEqual(run("fsw.serial", rows), ["switch", "core", "core", None, None, None])

    def test_sparse_instances(self):
        rows = data(500, sparse=True)
        for group, expected in [
            ("state", 5),
            ("traffic", 4),
            ("quality", 5),
            ("poe", 3),
            ("sensor", 3),
        ]:
            indices = []
            for column in TABLES[group]:
                head = oid(column)
                indices.append({k[len(head) :] for k in rows if k[: len(head)] == head})
            self.assertEqual(len(set.intersection(*indices)), expected)
        self.assertIn(oid("1.3.6.1.2.1.105.1.1.1.6.2.1"), rows)

    def test_optional_tables(self):
        rows = data(500, core=True)
        template = TEMPLATES[0]
        macros = {m["macro"]: m["value"] for m in template["macros"]}
        for source in template["items"]:
            if source["type"] != "SNMP_AGENT":
                continue
            roots = source["snmp_oid"].split("[")[1][:-1].split(",")
            self.assertTrue(any(k[: len(oid(roots[0]))] == oid(roots[0]) for k in rows))
        for section in ("poe", "power", "hardware", "sensor", "vlan", "stp"):
            minimum = "{$FSW." + section.upper() + ".MIN}"
            self.assertEqual(macros[minimum], "0")
            row = next(i for i in template["items"] if i["key"] == f"fsw.{section}.rows")
            self.assertTrue(row["triggers"][0]["expression"].startswith(minimum + ">0 and ("))

    def test_single_owner(self):
        t = TEMPLATES[0]
        self.assertEqual(t["template"], "FortiSwitch by SNMP")
        self.assertFalse(t.get("templates"))
        static = [x for i in t["items"] for x in i.get("triggers", [])]
        dynamic = [x for r in t["discovery_rules"] for x in r.get("trigger_prototypes", [])]
        self.assertEqual((len(static), len(dynamic)), (13, 10))
        for x in static + dynamic:
            self.assertIn("/FortiSwitch by SNMP/", x["expression"])
            self.assertNotIn("/FortiSwitch ", x["expression"].replace("/FortiSwitch by SNMP/", "/"))
        for d in recurse(EXPORT):
            if "host" in d:
                self.assertEqual(d["host"], t["template"])

    def test_traffic(self):
        rule = next(
            r for r in TEMPLATES[0]["discovery_rules"] if r["key"] == "fsw.traffic.discovery"
        )
        for item, col, bps in zip(rule["item_prototypes"][:2], (6, 10), (1000000, 2000000)):
            o = "1.3.6.1.2.1.31.1.1.1." + str(col)
            steps = item["preprocessing"]
            self.assertEqual(steps[0]["parameters"][0], o + ".{#SNMPINDEX}")
            self.assertEqual(steps[1]["type"], "CHANGE_PER_SECOND")
            self.assertEqual(steps[2]["parameters"], ["8"])
            values = [int(data(t)[oid(o + ".1")]) for t in (500, 560)]
            self.assertGreater(min(values), 2**32)
            self.assertEqual((values[1] - values[0]) * 8 / 60, bps)

    def test_alert_policy(self):
        macros = {m["macro"]: m["value"] for m in TEMPLATES[0]["macros"]}
        self.assertEqual(macros["{$FSW.LINK.ALERT}"], "0")
        for t in TEMPLATES:
            for d in t["discovery_rules"]:
                self.assertEqual(d["lifetime"], "30d")
                self.assertEqual(d["enabled_lifetime"], "1h")
                for i in d["item_prototypes"]:
                    self.assertEqual(i["type"], "DEPENDENT")
        self.assertEqual(len(TEMPLATES[0]["dashboards"][0]["pages"]), 3)


if __name__ == "__main__":
    unittest.main()
