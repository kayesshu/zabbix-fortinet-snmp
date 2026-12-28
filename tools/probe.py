#!/usr/bin/env python3
"""Read-only SNMP checks. Use --ask-community for v2c or a configured Net-SNMP profile."""

import argparse
import datetime
import getpass
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import warnings

U = "1.3.6.1.2.1.1.3.0"
ID = "1.3.6.1.2.1.1.2.0"
INVENTORY = {
    "sysName": "1.3.6.1.2.1.1.5",
    "fsSysSerial": "1.3.6.1.4.1.12356.106.1.1.1",
    "fnSysSerial": "1.3.6.1.4.1.12356.100.1.1.1",
}
TABLES = {
    "mem": ["1.3.6.1.4.1.12356.106.4.1.3", "1.3.6.1.4.1.12356.106.4.1.4"],
    "state": ["1.3.6.1.2.1.31.1.1.1.1", "1.3.6.1.2.1.2.2.1.7", "1.3.6.1.2.1.2.2.1.8"],
    "traffic": [
        "1.3.6.1.2.1.31.1.1.1.1",
        "1.3.6.1.2.1.31.1.1.1.6",
        "1.3.6.1.2.1.31.1.1.1.10",
        "1.3.6.1.2.1.31.1.1.1.15",
    ],
    "quality": [
        "1.3.6.1.2.1.31.1.1.1.1",
        "1.3.6.1.2.1.2.2.1.14",
        "1.3.6.1.2.1.2.2.1.20",
        "1.3.6.1.2.1.2.2.1.13",
        "1.3.6.1.2.1.2.2.1.19",
    ],
    "poe": ["1.3.6.1.2.1.105.1.1.1.6"],
    "power": ["1.3.6.1.2.1.105.1.3.1.1.2", "1.3.6.1.2.1.105.1.3.1.1.4"],
    "sensor": [
        "1.3.6.1.2.1.99.1.1.1.1",
        "1.3.6.1.2.1.99.1.1.1.2",
        "1.3.6.1.2.1.99.1.1.1.3",
        "1.3.6.1.2.1.99.1.1.1.4",
        "1.3.6.1.2.1.99.1.1.1.5",
    ],
    "hardware": ["1.3.6.1.2.1.47.1.1.1.1.5", "1.3.6.1.2.1.131.1.1.1.3"],
    "stp": ["1.3.6.1.2.1.17.2.15.1.3"],
    "vlan": ["1.3.6.1.2.1.17.7.1.4.3.1.1"],
}
FORMAT = re.compile(r"^\.?([0-9.]+)\s+=\s*(.*)$")
ERRORS = [
    ("nosuchname", "noSuchName"),
    ("no such instance", "noSuchInstance"),
    ("no such object", "noSuchObject"),
    ("no more variables", "endOfMibView"),
    ("timeout", "timeout"),
    ("notimewindow", "timeWindow"),
    ("time window", "timeWindow"),
    ("unknown user", "user"),
    ("authentication failure", "auth"),
    ("authorizationerror", "denied"),
    ("too big", "tooBig"),
    ("toobig", "tooBig"),
    ("no community", "missingCommunity"),
    ("no securityname", "missingUser"),
    ("oid not increasing", "nonIncreasingOID"),
]


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def read(a, oids, bulk=False):
    args = ["snmpbulkwalk", "-Cr" + str(a.repetitions)] if bulk else ["snmpget", "-Cf"]
    query = oids
    args += ["-v", a.version, "-On", "-Oe", "-Ot", "-t", str(a.timeout), "-r", str(a.retries)]
    if a.version == "3":
        args += ["-l", "authPriv"]
    args += [a.target] + ["." + oid for oid in query]
    try:
        wait = a.timeout * (a.retries + 1)
        result = subprocess.run(
            args,
            capture_output=True,
            timeout=max(30, wait * 3 + 2) if bulk else wait + 6,
            env=a.client_env,
            text=True,
            errors="replace",
        )
    except subprocess.TimeoutExpired:
        return "processTimeout", {}
    except OSError:
        return "clientError", {}
    values = {}
    error = None
    for line in result.stdout.splitlines():
        match = FORMAT.match(line)
        if not match:
            continue
        oid, value = match.groups()
        if (bulk and not (oid == oids[0] or oid.startswith(oids[0] + "."))) or (
            not bulk and oid not in oids
        ):
            return "unexpectedOID", {}
        if bulk and values and value.lower().startswith("no more variables"):
            # A completed walk may end with endOfMibView on its final row.
            continue
        if value.lower().startswith(("no such", "no more variables")):
            error = next(
                (name for pattern, name in ERRORS if pattern in value.lower()), "exception"
            )
            continue
        if not value.strip() or value.strip() in ('""', 'STRING: ""', "STRING:"):
            error = "emptyValue"
            continue
        if bulk and oid == oids[0]:
            return "noRows", {}
        if oid in values:
            return "duplicateOID", {}
        values[oid] = value
    if result.returncode or error or not values:
        text = (result.stdout + "\n" + result.stderr).lower()
        reason = error or next(
            (name for pattern, name in ERRORS if pattern in text),
            "clientOrAgentError" if result.returncode else "noRows",
        )
        return reason, values
    if not bulk and set(values) != set(oids):
        return "incomplete", values
    return "ok", values


# FortiSwitchOS model IDs. Leave unknown models eligible for capability checks.
MODELS = {
    f"1.3.6.1.4.1.12356.106.{branch}.{suffix}": name
    for branch in (1, 5)
    for suffix, name in ((1102, "FS-110G-FPOE"), (12410, "FS-124F"), (12411, "FS-124F-POE"))
}


def assess_poe(report, detection):
    """Distinguish readable placeholder rows from useful PoE data."""
    ports = report["groups"]["poe"]
    power = report["groups"]["power"]
    if report.get("modelName") == "FS-124F":
        for group in (ports, power):
            group.update(candidate=False, reason="nonPoEModel")
    elif ports["candidate"]:
        states = {v.strip() for v in detection.values()}
        if not states or not all(re.fullmatch(r"(?:INTEGER: *)?[1-6]", v) for v in states):
            ports.update(candidate=False, reason="verifyDetectionStates")
        elif all(v.endswith("1") for v in states):
            ports["allDisabled"] = True
            if not power["candidate"]:
                ports.update(candidate=False, reason="allDisabledNoBudget")


def probe(a):
    report = {"utc": utc(), "protocol": a.version, "groups": {}}
    for key, oid in [
        ("uptime", U),
        ("model", ID),
        ("firmware", "1.3.6.1.4.1.12356.106.4.1.1.0"),
        ("cpu", "1.3.6.1.4.1.12356.106.4.1.2.0"),
    ]:
        code, result = read(a, [oid])
        report[key] = code
        if key == "uptime" and code != "ok":
            report["stop"] = "Check access before testing other OIDs."
            print(json.dumps(report, indent=2))
            return 2
        if key == "model" and code == "ok":
            report["switchBranch"] = bool(
                re.fullmatch(r"(?:OID:\s*)?\.?1\.3\.6\.1\.4\.1\.12356\.106\.[0-9.]+", result[oid])
            )
            model_oid = result[oid].split(":")[-1].strip().lstrip(".")
            if model_oid in MODELS:
                report["modelName"] = MODELS[model_oid]
    # Report only readability. Never print system names or serial numbers.
    report["inventory"] = {}
    if report.get("switchBranch"):
        for symbol, root in INVENTORY.items():
            status, values = read(a, [root], True)
            if status == "ok" and root + ".0" not in values:
                status = "noScalar"
            report["inventory"][symbol] = status
    cache = {}
    ready = all(
        report.get(k) == "ok" for k in ("uptime", "model", "cpu", "firmware")
    ) and report.get("switchBranch", False)
    for group, cols in TABLES.items():
        coverage, statuses = [], []
        for oid in cols:
            if oid not in cache:
                cache[oid] = read(a, [oid], True)
                time.sleep(0.1)
            code, values = cache[oid]
            statuses.append(code)
            ids = {
                key[len(oid) + 1 :] for key, v in values.items() if v not in ('""', 'STRING: ""')
            }
            if group == "hardware" and oid == cols[0]:
                ids = {
                    key[len(oid) + 1 :]
                    for key, v in values.items()
                    if v in ("INTEGER: 6", "INTEGER: 7")
                }
            if (
                group == "traffic"
                and oid in cols[1:3]
                and values
                and any(not v.startswith("Counter64:") for v in values.values())
            ):
                statuses[-1] = "verifyCounterType"
            if (
                group == "mem"
                and oid == cols[1]
                and not re.search(r"\b[1-9]\d*$", values.get(oid + ".0", ""))
            ):
                statuses[-1] = "verifyCapacity"
            coverage.append(ids if code == "ok" else set())
        complete = set.intersection(*coverage)
        if group == "mem":
            complete &= {"0"}
        eligible = bool(complete) and all(x == "ok" for x in statuses)
        if group in ("mem", "state", "traffic", "quality"):
            ready = ready and eligible
        report["groups"][group] = {
            "columns": statuses,
            "complete": len(complete),
            "counts": list(map(len, coverage)),
            "candidate": eligible,
        }
    assess_poe(report, cache[TABLES["poe"][0]][1])
    report["coreCandidate"] = ready
    print(json.dumps(report, indent=2))
    return 0 if ready else 1


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("target", help="DNS name or IPv4 address with optional :port")
    p.add_argument("--version", choices=["2c", "3"], default="2c")
    p.add_argument("--ask-community", action="store_true", help="Prompt for the v2c read community")
    p.add_argument("--repetitions", type=int, default=5, choices=range(1, 26))
    p.add_argument("--timeout", type=int, default=3, choices=range(1, 11))
    p.add_argument("--retries", type=int, default=1, choices=range(0, 4))
    a = p.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*(?::[0-9]{1,5})?", a.target):
        p.error("Enter one IPv4 address or host name.")
    if ":" in a.target and not 1 <= int(a.target.split(":")[1]) <= 65535:
        p.error("Invalid port.")
    if a.ask_community and a.version != "2c":
        p.error("Use a Net-SNMP authPriv profile for v3.")
    if not all(shutil.which(x) for x in ["snmpget", "snmpbulkwalk"]):
        p.error("Install Net-SNMP client utilities.")
    a.client_env = dict(os.environ, LC_ALL="C", MIBS="")
    if not a.ask_community:
        return probe(a)
    warnings.simplefilter("error", getpass.GetPassWarning)
    try:
        secret = getpass.getpass("SNMPv2c read community (hidden): ")
    except (getpass.GetPassWarning, EOFError):
        p.error("Use a private terminal or a Net-SNMP profile.")
    if not re.fullmatch(r"[A-Za-z0-9_@.!%+~:/=-]+", secret):
        p.error("Use a Net-SNMP profile for communities with special characters.")
    with tempfile.TemporaryDirectory(prefix="fsw-") as directory:
        path = Path(directory) / "snmp.conf"
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write("defCommunity " + secret + "\n")
        a.client_env["SNMPCONFPATH"] = directory
        return probe(a)


if __name__ == "__main__":
    raise SystemExit(main())
