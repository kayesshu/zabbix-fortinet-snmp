"""Offline checks plus an optional Net-SNMP loopback test. No production data."""
import io
import json
import secrets
from contextlib import redirect_stdout, redirect_stderr
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace

import agent
from agent import oid, v

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import probe_fortigate as fg

base_rows = agent.data


def fixture(elapsed, *args):
    rows = {k: val for k, val in base_rows(elapsed, core=True).items()
            if k[:6] == (1, 3, 6, 1, 2, 1)}
    rows[oid(fg.ID)] = v.ObjectIdentifier(oid("1.3.6.1.4.1.12356.101.1.942"))
    for name in fg.SCALARS:
        val = v.Gauge32(42)
        if name == "fgSysVersion":
            val = v.OctetString("v7.6.9,build0000")
        elif name == "fnSysSerial":
            val = v.OctetString("PRIVATE_SERIAL")
        elif name == "fgVWLHealthCheckLinkNumber":
            val = v.Integer(2)
        elif name == "fgSysDiskCapacity":
            val = v.Gauge32(0)
        rows[oid(fg.VENDOR[name][0] + ".0")] = val
    for i, index in enumerate(("9", "40")):
        fields = {"Name": v.OctetString("PRIVATE_CHECK"), "Seq": v.Gauge32(i+1),
                  "IfName": v.OctetString("PRIVATE_IF" + index), "State": v.Integer(i),
                  "Latency": v.OctetString("8.7 ms" if not i else "n/a"),
                  "Jitter": v.OctetString("1.22"), "PacketLoss": v.OctetString("0.0%")}
        for name, val in fields.items():
            rows[oid("1.3.6.1.4.1.12356.101.4.9.2.1." + str(
                {"Name": 2, "Seq": 3, "IfName": 14, "State": 4,
                 "Latency": 5, "Jitter": 6, "PacketLoss": 9}[name]) + "." + index)] = val
    return rows


class GateTests(unittest.TestCase):
    def test_reference(self):
        self.assertEqual(len(fg.VENDOR), len(set(v[0] for v in fg.VENDOR.values())))
        names = {name for group in fg.GROUPS.values() for name in group}
        self.assertEqual(names | set(fg.SCALARS) | {"fgt90g"}, set(fg.VENDOR) | set(fg.STANDARD))
        self.assertTrue(all(v[0].startswith("1.3.6.1.4.1.12356.") for v in fg.VENDOR.values()))

    def test_mib_drift(self):
        core = "FORTINET-CORE-MIB DEFINITIONS ::= BEGIN\nfortinet MODULE-IDENTITY ::= { enterprises 12356 }"
        gate = ("FORTINET-FORTIGATE-MIB DEFINITIONS ::= BEGIN\n"
                "fnFortiGateMib MODULE-IDENTITY ::= { fortinet 101 }\n"
                "fgModel OBJECT IDENTIFIER ::= { fnFortiGateMib 1 }\n"
                "fgt90g OBJECT IDENTIFIER ::= { fgModel 942 }\n")
        self.assertNotIn("fgt90g", fg.audit_mibs(core, gate)["differences"])
        changed = fg.audit_mibs(core, gate.replace("942", "943"))["differences"]
        self.assertEqual(changed["fgt90g"], "oidMismatch")
        self.assertEqual(changed["fgSysVersion"], "unresolved")
        with self.assertRaises(ValueError):
            fg.audit_mibs(gate, core)

    def test_format(self):
        for value in ("0", "7.4", ".82"):
            self.assertEqual(fg.quality_format('STRING: "' + value + '"', False), "numeric")
        for value in ("-1", "unknown", "nan", "1.2%", "123 sec"):
            self.assertEqual(fg.quality_format(value, False), "other")
        self.assertEqual(fg.quality_format("100.01%", True), "outOfRange")
        self.assertEqual(fg.quality_format("100%", True), "withUnit")

    def test_no_vendor_requests_for_wrong_device(self):
        with patch.object(fg, "read", side_effect=[("timeout", {}), ("ok", {fg.ID: "OID: .1.3.6.1.2.1"})]) as call:
            result = fg.inventory(SimpleNamespace(audit=None, version="2c", repetitions=5))
        self.assertIn("stop", result)
        self.assertEqual(call.call_count, 2)

    def test_timeout_unknown_model(self):
        with patch.object(fg, "read", return_value=("timeout", {})) as call:
            result = fg.inventory(SimpleNamespace(audit=None, version="1", repetitions=5))
        self.assertIsNone(result["fg90g"])
        self.assertEqual(call.call_count, 2)
        self.assertIn("timed out", result["stop"])

    def test_changed_bandwidth_syntax(self):
        core = "FORTINET-CORE-MIB DEFINITIONS ::= BEGIN\nfortinet MODULE-IDENTITY ::= { enterprises 12356 }"
        gate = ("FORTINET-FORTIGATE-MIB DEFINITIONS ::= BEGIN\n"
                "fnFortiGateMib MODULE-IDENTITY ::= { fortinet 101 }\n"
                "fgSystem OBJECT IDENTIFIER ::= { fnFortiGateMib 4 }\n"
                "fgVWL OBJECT IDENTIFIER ::= { fgSystem 9 }\n"
                "fgTable OBJECT IDENTIFIER ::= { fgVWL 2 }\n"
                "fgEntry OBJECT IDENTIFIER ::= { fgTable 1 }\n"
                "fgVWLHealthCheckLinkBandwidthIn OBJECT-TYPE SYNTAX Gauge32 ::= { fgEntry 11 }\n")
        key = "fgVWLHealthCheckLinkBandwidthIn"
        audit = fg.audit_mibs(core, gate)
        self.assertEqual(audit["changedSyntax"][key], {"local": "Gauge32", "reference": "Counter32"})
        self.assertNotIn(key, audit["differences"])
        other = fg.audit_mibs(core, gate.replace("Gauge32", "DisplayString"))
        self.assertEqual(other["differences"][key], "syntaxMismatch")
        moved = fg.audit_mibs(core, gate.replace("fgEntry 11", "fgEntry 12"))
        self.assertEqual(moved["differences"][key], "oidMismatch")

    def test_sdwan_unavailable_is_distinct(self):
        data = {n: {str(i): "1" for i in range(4)} for g in ("sdwan", "sdwanQuality")
                for n in fg.GROUPS[g]}
        data["fgVWLHealthCheckLinkState"] = {str(i): str(i) for i in range(4)}
        result = fg.summarize_sdwan(data, "4")
        self.assertEqual([result[k] for k in ("alive", "dead", "unavailable", "unknownState")],
                         [1, 1, 1, 1])
        self.assertFalse(result["allLinksCovered"])

    def test_v1_counter64_omitted(self):
        def answer(a, oids, bulk=False):
            root = oids[0]
            if root == fg.ID:
                return "ok", {root: "OID: ." + fg.VENDOR["fgt90g"][0]}
            self.assertNotIn(root, [fg.STANDARD[n] for n in ("ifHCInOctets", "ifHCOutOctets")])
            self.assertFalse(any(root in (oid, oid + ".0") for oid, kind in fg.VENDOR.values()
                                 if kind == "Counter64"))
            return "ok", {root + (".1" if bulk else ""): "INTEGER: 1"}

        with patch.object(fg, "read", side_effect=answer):
            out = fg.inventory(SimpleNamespace(version="1", repetitions=5, identity_only=False, audit=None))
        self.assertTrue(out["basicReadable"])
        self.assertFalse(out["coreCandidate"])
        self.assertEqual(out["groups"]["traffic32"]["complete"], 1)
        self.assertEqual(out["scalars"]["fgSysUpTime"], "requiresV2OrV3")

    def test_v3_privacy_selection(self):
        for args, selected in (([], None), (["--ask-v3"], "AES-256"),
                               (["--ask-v3", "--priv", "AES128"], "AES"),
                               (["--ask-v3", "--priv", "aes-256"], "AES-256"),
                               (["--priv", "AES256"], "AES-256")):
            argv = ["probe", "localhost", "--version", "3", "--identity-only"] + args
            result = subprocess.CompletedProcess([], 1, "", "Invalid privacy protocol specified after -3x flag")
            with patch.object(sys, "argv", argv), patch.object(shutil, "which", return_value="snmpget"), \
                    patch.object(fg.getpass, "getpass", side_effect=["test", "auth_dummy", "priv_dummy"]) as ask, \
                    patch.object(subprocess, "run", return_value=result) as run, \
                    redirect_stdout(io.StringIO()) as out:
                self.assertEqual(fg.main(), 2)
            report = json.loads(out.getvalue())
            self.assertIn("Net-SNMP rejected", report["stop"])
            if "--ask-v3" in args:
                self.assertIn("AES-256" if selected == "AES-256" else "AES-128", ask.call_args.args[0])
            else:
                ask.assert_not_called()
            for call in run.call_args_list:
                cmd = call.args[0]
                self.assertFalse(any("dummy" in arg for arg in cmd))
                if selected:
                    self.assertEqual(cmd[cmd.index("-x") + 1], selected)
                else:
                    self.assertNotIn("-x", cmd)

    def test_v3_passphrase_errors_are_local_and_specific(self):
        argv = ["probe", "localhost", "--version", "3", "--ask-v3"]
        for prompts, error in ((["test", "short!"], "Authentication passphrase"),
                               (["test", "valid&$!", "tiny#"], "Privacy passphrase"),
                               (["test", "valid&$!", "two\nlines"], "single line")):
            with patch.object(sys, "argv", argv), patch.object(shutil, "which", return_value="snmpget"), \
                    patch.object(fg.getpass, "getpass", side_effect=prompts), \
                    patch.object(subprocess, "run") as run, redirect_stderr(io.StringIO()) as err, \
                    self.assertRaises(SystemExit):
                fg.main()
            run.assert_not_called()
            self.assertIn(error, err.getvalue())
            for secret in prompts[1:]:
                self.assertNotIn(secret, err.getvalue())

    def test_v3_temporary_profile(self):
        argv = ["probe", "localhost", "--version", "3", "--ask-v3"]
        prompts = ["test", " #$[] \"abc\\def' ", " prívacy#{};* "]
        profiles = []

        def inspect(args):
            path = Path(args.client_env["SNMPCONFPATH"]) / "snmp.conf"
            profiles.append(path)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            content = path.read_text()
            for name in ("defAuthMasterKey", "defPrivMasterKey"):
                self.assertRegex(content, name + r" 0x[a-f0-9]{64}\n")
            for secret in prompts[1:]:
                self.assertNotIn(secret, content)
            return 0

        with patch.object(sys, "argv", argv), patch.object(shutil, "which", return_value="snmpget"), \
                patch.object(fg.getpass, "getpass", side_effect=prompts), patch.object(fg, "probe", inspect):
            self.assertEqual(fg.main(), 0)
        self.assertFalse(profiles[0].exists())

    def test_privacy_requires_v3(self):
        for version in ("1", "2c"):
            argv = ["probe", "localhost", "--version", version, "--priv", "AES256"]
            with patch.object(sys, "argv", argv), redirect_stderr(io.StringIO()) as err, \
                    self.assertRaises(SystemExit):
                fg.main()
            self.assertIn("--priv requires", err.getvalue())

    @unittest.skipUnless(all(shutil.which(x) for x in ("snmpd", "snmpget", "snmpwalk", "snmpbulkwalk")),
                         "Install Net-SNMP including the test daemon")
    def test_prompted_versions_on_loopback(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            target = "127.0.0.1:" + str(sock.getsockname()[1])
        with tempfile.TemporaryDirectory() as d:
            config = Path(d) / "snmpd.conf"
            user = "test_" + secrets.token_hex(4)
            community, auth, priv = [secrets.token_hex(14) for _ in range(3)]
            auth += "#$&()[]{};,^*?<>|"
            priv += " $ #@!%&*()[]{};="
            config.write_text(
                f"agentAddress udp:{target}\nsysObjectID .1.3.6.1.4.1.12356.101.1.942\n"
                f"rocommunity {community} 127.0.0.1\n"
                f"createUser {user} SHA-256 {auth} AES \"{priv}\"\nrouser {user} priv\n"
                f"createUser {user}_256 SHA-256 {auth} AES-256 \"{priv}\"\nrouser {user}_256 priv\n")
            proc = subprocess.Popen(
                ["snmpd", "-f", "-Lo", "-C", "-c", str(config), "-p", d + "/pid"],
                env=dict(os.environ, SNMP_PERSISTENT_DIR=d + "/state", HOME=d, MIBS=""),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                time.sleep(1)
                self.assertIsNone(proc.poll())
                for version, aes256 in (("1", False), ("2", False), ("3", False), ("3", True)):
                    argv = ["probe", target, "--version", version, "--timeout", "1",
                            "--retries", "0", "--source-ip", "127.0.0.1"]
                    argv += ["--ask-v3"] if version == "3" else ["--ask-community"]
                    prompts = [user, auth, priv] if version == "3" else [community]
                    if aes256:
                        prompts[0] += "_256"
                    elif version == "3":
                        argv += ["--priv", "AES128"]
                    for quick in (True, False):
                        stdout, stderr = io.StringIO(), io.StringIO()
                        with patch.object(sys, "argv", argv + (["--identity-only"] if quick else [])), \
                                patch.object(fg.getpass, "getpass", side_effect=prompts), \
                                redirect_stdout(stdout), redirect_stderr(stderr):
                            code = fg.main()
                        for secret in prompts:
                            self.assertFalse(secret in stdout.getvalue() + stderr.getvalue())
                        report = json.loads(stdout.getvalue())
                        self.assertEqual(report["version"], "2c" if version == "2" else version)
                        if version == "3":
                            self.assertEqual(report["privacyProtocol"], "AES256" if aes256 else "AES128")
                        self.assertTrue(report["fg90g"], (version, aes256, report["scalars"]))
                        if quick:
                            self.assertEqual(code, 0)
                            self.assertEqual(len(report["scalars"]), 2)
                        else:
                            # Real Net-SNMP has standard interfaces but no FortiGate enterprise metrics.
                            self.assertEqual(code, 1)
                            key = "traffic32" if version == "1" else "traffic"
                            self.assertGreater(report["groups"][key]["complete"], 0, (version, report["groups"][key]))
            finally:
                proc.terminate()
                proc.wait(timeout=5)

    def test_sparse_quality(self):
        data = {n: {"7": "1"} for g in ("sdwan", "sdwanQuality") for n in fg.GROUPS[g]}
        data["fgVWLHealthCheckLinkState"]["7"] = "0"
        data["fgVWLHealthCheckLinkJitter"] = {"3": "0.5"}
        status = fg.summarize_sdwan(data, "2")
        self.assertEqual(status["aliveMissingQuality"], 1)
        self.assertFalse(status["allLinksCovered"])

    @unittest.skipUnless(shutil.which("snmpget") and shutil.which("snmpbulkwalk"), "Install Net-SNMP")
    def test_net_snmp(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = str(sock.getsockname()[1])
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "snmp.conf").write_text("defCommunity fixture\n")
            agent_process = subprocess.Popen([sys.executable, __file__, "--port", port])
            try:
                time.sleep(0.7)
                result = subprocess.run(
                    [sys.executable, str(ROOT / "tools/probe_fortigate.py"),
                     "127.0.0.1:" + port, "--timeout", "1", "--retries", "0"],
                    env=dict(os.environ, SNMPCONFPATH=d), capture_output=True, text=True, timeout=45)
            finally:
                agent_process.terminate()
                agent_process.wait(timeout=5)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        out = json.loads(result.stdout)
        self.assertTrue(out["fg90g"] and out["firmwareMatches769"])
        self.assertFalse(out["diskCapacityPositive"])
        self.assertEqual(out["groups"]["traffic"]["complete"], 5)
        self.assertEqual(out["groups"]["sensors"]["complete"], 0)
        sd = out["sdwan"]
        self.assertEqual([sd["alive"], sd["dead"], sd["usableQualityRows"]], [1, 1, 1])
        self.assertTrue(sd["allLinksCovered"])
        self.assertEqual(sd["aliveMissingQuality"], 0)
        for word in ("PRIVATE_", "127.0.0.1", "fixture", "port100", "8.7 ms"):
            self.assertNotIn(word, result.stdout + result.stderr)


if __name__ == "__main__":
    if "--port" in sys.argv:
        agent.data = fixture
        agent.main()
    else:
        unittest.main()
