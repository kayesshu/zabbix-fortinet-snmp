"""Simulated VM checks. Only loopback traffic, dummy names and documentation data."""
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
import probe_forti_vm as vm

PRODUCTS = {"faz": "FortiAnalyzer", "fmg": "FortiManager"}
base_rows = agent.data


def fixture(product, elapsed, sparse=False, fault=False, core=False):
    rows = {k: val for k, val in base_rows(elapsed, core=True).items() if k[:6] == (1, 3, 6, 1, 2, 1)}
    rows[oid(vm.ID)] = v.ObjectIdentifier(oid(vm.MODELS[product]))
    rows[oid("1.3.6.1.2.1.1.5.0")] = v.OctetString("PRIVATE_HOST")
    values = dict(zip(vm.CORE, (20, 2000, 8000, 12000, 20000, "v7.6.4-build1234 PRIVATE_NAME")))
    if not core:
        values.update(zip(vm.COMMON, ("PRIVATE_SERIAL", 2, 2, 5, 0)))
        if product == "faz":
            values.update(zip(vm.LOG, (123, 12345, 12250, 8, 1510, 3130, 1630)))
    def put(n, index, value):
        key, kind = vm.VENDOR[n]
        constructor = (v.OctetString if kind == "DisplayString" else
                       v.Gauge32 if kind in ("Gauge32", "FmTenths", "FmHundredths") else v.Integer)
        rows[oid(key + "." + str(index))] = constructor(value)

    for name, val in values.items():
        put(name, 0, val)
    if core:
        return rows
    for group, names in vm.TABLES[product].items():
        for idx in ([9] if group == "forward" else [3, 17]):
            for name in names:
                if sparse and idx == 17 and name == "fmDeviceEntConfigState":
                    continue
                value = {"FmHundredths": 3578, "FmTenths": 321, "Gauge32": 90,
                         "DisplayString": "PRIVATE_LABEL" + str(idx)}.get(vm.VENDOR[name][1], 1)
                if name == "fmDeviceEntConfigState" and idx == 3 and fault:
                    value = 2
                put(name, idx, value)
    return rows


if __name__ == "__main__" and "--port" in sys.argv:
    product = sys.argv.pop(1)
    agent.data = lambda *args: fixture(product, *args)
    agent.main()


class VMTests(unittest.TestCase):
    def test_templates(self):
        seen = set()
        for code, product in PRODUCTS.items():
            text = (ROOT / "templates" / (product.lower() + ".yaml")).read_text()
            export = yaml.safe_load(text)["zabbix_export"]
            self.assertEqual(export["version"], "7.4")
            template, = export["templates"]
            self.assertEqual(template["template"], product + " VM by SNMP")
            self.assertNotIn("dot3Stats", text)
            self.assertNotIn("1.3.6.1.4.1.12356.101.", text)
            items = template["items"]
            self.assertEqual(len([i for i in items if i["type"] == "SNMP_AGENT"]), 19 if code == "faz" else 16)
            self.assertEqual(len(template["discovery_rules"]), 6 if code == "faz" else 5)
            self.assertCountEqual([i["inventory_link"] for i in items if "inventory_link" in i],
                                  ["TYPE", "VENDOR", "NAME", "MODEL", "OS", "OS_FULL", "SERIALNO_A"])
            roots = {i.get("snmp_oid") for i in items}
            for name in vm.CORE:
                self.assertIn("get[" + vm.VENDOR[name][0] + ".0]", roots)
            for cols in vm.TABLES[code].values():
                for col in cols:
                    self.assertIn(vm.VENDOR[col][0], text)
            for item in items + template["discovery_rules"]:
                self.assertTrue(item["key"].startswith(code + "vm."))
                self.assertNotIn(item["uuid"], seen)
                seen.add(item["uuid"])
                if item["type"] == "CALCULATED":
                    self.assertIn("nodata(", item["params"])
                    self.assertEqual(item["preprocessing"][0]["type"], "CHECK_NOT_SUPPORTED")

    def test_vm_dashboard_layout(self):
        for product in PRODUCTS.values():
            path = ROOT / "templates" / (product.lower() + ".yaml")
            template, = yaml.safe_load(path.read_text())["zabbix_export"]["templates"]
            dashboard, = template["dashboards"]
            pages = dashboard["pages"]
            middle = ["Logging", "ADOMs and log sources"] if product == "FortiAnalyzer" else ["Management"]
            self.assertEqual([p["name"] for p in pages],
                             ["System", *middle, "Bandwidth", "Errors and discards"])
            keys = {item["key"] for item in template["items"]}
            for page in pages:
                occupied = set()
                for widget in page["widgets"]:
                    x, y, w, h = (int(widget.get(k, 0)) for k in ("x", "y", "width", "height"))
                    cells = {(i, j) for i in range(x, x+w) for j in range(y, y+h)}
                    self.assertTrue(cells and occupied.isdisjoint(cells), page["name"])
                    self.assertLessEqual(x + w, 72)
                    occupied.update(cells)
                    if widget["type"] != "item":
                        continue
                    fields = {f["name"]: f["value"] for f in widget["fields"]}
                    key = fields["itemid.0"]["key"]
                    self.assertIn(key, keys)
                    if key.endswith((".version", ".uptime")):
                        self.assertGreaterEqual(w, 27)
                        self.assertLessEqual(int(fields["value_size"]), 32)
                    if key.endswith((".rows", ".count")):
                        self.assertEqual(fields["decimal_places"], "0")

    def test_mismatch_stops_after_identity(self):
        a = SimpleNamespace(product="fmg", audit=None, version="2c", repetitions=5)
        with patch.object(vm, "read", side_effect=[("ok", {vm.U: "42"}),
                                                ("ok", {vm.ID: "OID: ." + vm.MODELS["faz"]})]) as poll:
            self.assertIn("stop", vm.inventory(a))
            self.assertEqual(poll.call_count, 2)

    def test_mib_mismatch_skips_object(self):
        audit = {"differences": {"fmSysCpuUsage": "oidMismatch"}}
        a = SimpleNamespace(product="fmg", audit=audit, version="2c", repetitions=5,
                            identity_only=False, interfaces_only=False)
        def mock_read(a, keys, bulk=False):
            self.assertNotEqual(keys[0], vm.VENDOR["fmSysCpuUsage"][0] + ".0")
            if keys[0] == vm.ID:
                return "ok", {vm.ID: "OID: ." + vm.MODELS["fmg"]}
            return "timeout", {}
        with patch.object(vm, "read", side_effect=mock_read):
            result = vm.inventory(a)
            self.assertEqual(result["scalars"]["fmSysCpuUsage"], "mibMismatch")
            self.assertFalse(result["coreCandidate"])

    @unittest.skipUnless(shutil.which("snmpget") and shutil.which("snmpbulkwalk"), "Needs Net-SNMP")
    def test_vm_loopback(self):
        for product, options in [("faz", []), ("fmg", ["--sparse"]), ("faz", ["--core"])]:
            with self.subTest(product=product, options=options):
                self.check_probe(product, options)

    def check_probe(self, product, options):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = str(sock.getsockname()[1])
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "snmp.conf").write_text("defCommunity fixture\n")
            proc = subprocess.Popen([sys.executable, __file__, product, "--port", port, *options])
            try:
                time.sleep(1)
                result = subprocess.run([sys.executable, vm.__file__, "127.0.0.1:" + port, "--product", product,
                                         "--timeout", "1", "--retries", "0"], env=dict(os.environ, SNMPCONFPATH=d),
                                        text=True, capture_output=True, timeout=45)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
        self.assertEqual(result.returncode, 0, (result.stderr + result.stdout)[:800])
        for private in ("PRIVATE_", "127.0.0.1", "fixture"):
            self.assertNotIn(private, result.stdout)
        out = json.loads(result.stdout)
        self.assertTrue(out["coreCandidate"] and out["interfaceCandidate"] and out["trafficCandidate"])
        self.assertEqual(out["firmwareVersion"], "7.6.4")
        self.assertEqual(out["firmwareBuild"], "1234")
        self.assertEqual(out["interfaces"]["stateAndQuality"], 5)
        dev = out["groups"]["device"]
        self.assertEqual(dev["usable"], 0 if "--core" in options else 2)
        self.assertEqual(dev["partial"], 1 if "--sparse" in options else 0)
        self.assertEqual("fmSysLogRateHr" in out["scalars"], product == "faz")


if __name__ == "__main__" and "--port" not in sys.argv:
    unittest.main()
