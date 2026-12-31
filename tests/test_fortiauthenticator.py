"""Regression checks for the approved FortiAuthenticator VM deployment."""
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import yaml

from tools import probe_fortiauthenticator as fac


class FortiAuthenticatorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = Path(__file__).resolve().parents[1] / "templates/fortiauthenticator.yaml"
        cls.template, = yaml.safe_load(source.read_text())["zabbix_export"]["templates"]
        cls.items = cls.template["items"]

    def test_inventory_and_dashboard(self):
        self.assertEqual(self.template["template"], "FortiAuthenticator VM by SNMP")
        self.assertEqual(self.template["vendor"]["version"], "7.4-" + fac.PROBE_VERSION)
        self.assertCountEqual([i["inventory_link"] for i in self.items if "inventory_link" in i],
                              ["TYPE", "VENDOR", "NAME", "MODEL", "SERIALNO_A", "OS_FULL", "OS"])
        dashboard, = self.template["dashboards"]
        self.assertEqual([p["name"] for p in dashboard["pages"] if p["widgets"]],
                         ["System", "Authentication", "Capacity", "Bandwidth", "Errors and discards"])
        rules = self.template["discovery_rules"]
        self.assertEqual(sorted(len(r["item_prototypes"]) for r in rules), [2, 3, 4])
        self.assertEqual(sum(i["type"] == "SNMP_AGENT" for i in self.items), 14)

    def test_vendor_coverage(self):
        auth = next(i for i in self.items if i["key"] == "facvm.auth.walk")
        self.assertEqual(auth["snmp_oid"], f"walk[{fac.FAC}.1.202]")
        self.assertEqual(auth["history"], "0")
        direct = [i["snmp_oid"][4:-1] for i in self.items
                  if i.get("snmp_oid", "").startswith("get[" + fac.FAC + ".")]
        dependent = [i["preprocessing"][0]["parameters"][0] for i in self.items
                     if i.get("master_item", {}).get("key") == auth["key"]]
        self.assertEqual((len(direct), len(dependent)), (7, 28))
        self.assertCountEqual(direct + dependent, [oid + ".0" for oid, _ in fac.VENDOR.values()])

    def test_no_downgrade(self):
        for args in (["--version", "1"], ["--version", "2c"], ["--auth", "SHA1"],
                     ["--priv", "AES128"], ["--ask-community"]):
            with self.subTest(args=args), patch("sys.argv", ["probe", "localhost"] + args), \
                    patch.object(fac.subprocess, "run") as client, redirect_stderr(StringIO()):
                with self.assertRaises(SystemExit) as exc:
                    fac.main()
                self.assertEqual(exc.exception.code, 2)
                client.assert_not_called()

    def test_security_flags_on_both_clients(self):
        args = SimpleNamespace(target="localhost", auth="SHA256", priv="AES256", repetitions=5,
                               timeout=3, retries=0, client_env={})
        for bulk in (True, False):
            with patch.object(fac.subprocess, "run", return_value=SimpleNamespace(
                    stdout="", stderr="", returncode=1)) as client:
                fac.read(args, [fac.U], bulk=bulk)
                cmd = client.call_args.args[0]
                self.assertEqual([cmd[cmd.index(k)+1] for k in ("-v", "-l", "-a", "-x")],
                                 ["3", "authPriv", "SHA-256", "AES-256"])
