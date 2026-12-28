#!/usr/bin/env python3
"""FortiExtender direct SNMP inventory. Reports family OID, firmware, counts and format checks."""

import argparse
import copy
import datetime
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import warnings

PROBE_VERSION = "0.2.1"
U = "1.3.6.1.2.1.1.3.0"
ID = "1.3.6.1.2.1.1.2.0"
FEX = "1.3.6.1.4.1.12356.121"
SYS = FEX + ".21.1"
MODEM = FEX + ".21.3.1.1"
USAGE = FEX + ".21.3.3.1"
# Only these numeric roots can be polled. Local MIBs never supply targets.
SCALARS = {
    "fnSysSerial": ("1.3.6.1.4.1.12356.100.1.1.1", "DisplayString"),
    "fextInfoImage": (SYS + ".1.1", "DisplayString"),
    "fextInfoModel": (SYS + ".1.3", "DisplayString"),
    "fextInfoSN": (SYS + ".1.5", "DisplayString"),
    "fextInfoVERSION": (SYS + ".1.9", "DisplayString"),
    "fextInfoCPUUsage": (SYS + ".2.1", "Integer32"),
    "fextInfoMemUsage": (SYS + ".2.2", "Integer32"),
    "fextInfoUptime": (SYS + ".2.3", "DisplayString"),
}
RADIO = {"Modem": 2, "SIMSlot": 7, "Service": 16, "RSSI": 22, "SignalStrength": 23,
         "Band": 26, "Bandwidth": 27, "SINR": 28, "RSRP": 29, "RSRQ": 30,
         "ConnectStatus": 32, "ReconnectCount": 33, "Uptime": 35, "Temperature": 37,
         "ActivateStatus": 38, "RoamingStatus": 39}
DATA = {"Modem": 2, "Slot": 3, "MB": 6, "Percentage": 7, "DataPlan": 8, "Overage": 9}
VENDOR = dict(SCALARS)
for suffix, arc in RADIO.items():
    VENDOR["fextInfoModemStatus" + suffix] = (MODEM + "." + str(arc),
                                             "Integer32" if arc == 33 else "DisplayString")
for suffix, arc in DATA.items():
    VENDOR["fextInfoModemDataUsage" + suffix] = (USAGE + "." + str(arc),
                                                "Integer32" if arc in (3, 6, 8) else "DisplayString")
STANDARD = {
    "ifDescr": "1.3.6.1.2.1.2.2.1.2",
    "ifName": "1.3.6.1.2.1.31.1.1.1.1",
    "ifAdminStatus": "1.3.6.1.2.1.2.2.1.7",
    "ifOperStatus": "1.3.6.1.2.1.2.2.1.8",
    "ifInOctets": "1.3.6.1.2.1.2.2.1.10",
    "ifOutOctets": "1.3.6.1.2.1.2.2.1.16",
    "ifHCInOctets": "1.3.6.1.2.1.31.1.1.1.6",
    "ifHCOutOctets": "1.3.6.1.2.1.31.1.1.1.10",
    "ifSpeed": "1.3.6.1.2.1.2.2.1.5",
    "ifHighSpeed": "1.3.6.1.2.1.31.1.1.1.15",
    "ifInErrors": "1.3.6.1.2.1.2.2.1.14",
    "ifOutErrors": "1.3.6.1.2.1.2.2.1.20",
    "ifInDiscards": "1.3.6.1.2.1.2.2.1.13",
    "ifOutDiscards": "1.3.6.1.2.1.2.2.1.19",
}
GROUPS = {
    "labels": ["ifName", "ifDescr"],
    "state": ["ifAdminStatus", "ifOperStatus"],
    "traffic": ["ifHCInOctets", "ifHCOutOctets"],
    "speed": ["ifHighSpeed", "ifSpeed"],
    "traffic32": ["ifInOctets", "ifOutOctets"],
    "quality": ["ifInErrors", "ifOutErrors", "ifInDiscards", "ifOutDiscards"],
    "modem": ["fextInfoModemStatus" + k for k in ("Modem", "ConnectStatus")],
    "radio": ["fextInfoModemStatus" + k for k in ("RSSI", "RSRP", "RSRQ", "SINR")],
    "modemDetails": ["fextInfoModemStatus" + k for k in RADIO
                     if k not in ("Modem", "ConnectStatus", "RSSI", "RSRP", "RSRQ", "SINR")],
    "usage": ["fextInfoModemDataUsage" + k for k in DATA],
}
FORMAT = re.compile(r"^\.?([0-9.]+)\s+=\s*(.*)$")
ERRORS = [
    ("invalid privacy protocol", "privacyProtocol"),
    ("unknown privacy protocol", "privacyProtocol"),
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
    ("unsupported security level", "securityLevel"),
    ("decryption error", "privacy"),
    ("unknown authentication protocol", "authProtocol"),
    ("invalid authentication protocol", "authProtocol"),
    ("oid not increasing", "nonIncreasingOID"),
]


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def read(a, oids, bulk=False):
    if not bulk:
        args = ["snmpget", "-Cf"]
    elif a.version == "1":
        args = ["snmpwalk", "-CI"]  # GETNEXT only, no fallback GET on empty columns
    else:
        args = ["snmpbulkwalk", "-Cr" + str(a.repetitions)]
    query = oids
    args += ["-v", a.version, "-On", "-Oe", "-Ot", "-t", str(a.timeout), "-r", str(a.retries)]
    if a.version == "3":
        args += ["-l", "authPriv"]
        if a.priv:
            # Explicit -x makes unsupported protocols fail at client startup.
            args += ["-x", {"AES128": "AES", "AES256": "AES-256"}[a.priv]]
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
            if not bulk:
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


def audit_mibs(core, extender):
    """Compare only selected OIDs, their syntax and access mode."""
    parents, syntax, access, revisions = {}, {}, {}, {}
    for module, raw in (("CORE", core), ("FORTIEXTENDER", extender)):
        raw = re.sub(r"--[^\n]*", "", raw)
        if not re.search(r"(?m)^\s*FORTINET-" + module + r"-MIB\s+DEFINITIONS\b", raw):
            raise ValueError("wrong module")
        stamp = re.search(r'LAST-UPDATED\s+"(\d{10,12}Z)"', raw)
        revisions[module] = stamp[1] if stamp else None
        for m in re.finditer(
            r"(?m)^[ \t]*([a-z][\w-]*)[ \t]+(?:OBJECT\s+IDENTIFIER|OBJECT-TYPE|MODULE-IDENTITY|OBJECT-IDENTITY)\b"
            r"((?:(?!::=)[\s\S])*?)::=\s*\{\s*([\w-]+)\s+(\d+)\s*\}", raw
        ):
            parents[m[1]] = (m[3], m[4])
            kind = re.search(r"\bSYNTAX\s+([\w-]+)", m[2])
            syntax[m[1]] = kind[1] if kind else "-"
            access[m[1]] = bool(re.search(r"\bMAX-ACCESS\s+read-only\b", m[2]))
    differences = {}
    for key, (oid, kind) in VENDOR.items():
        name, arcs = key, []
        while name in parents and len(arcs) < 32:
            name, arc = parents[name]
            arcs.insert(0, arc)
        if name != "enterprises":
            differences[key] = "unresolved"
        elif "1.3.6.1.4.1." + ".".join(arcs) != oid:
            differences[key] = "oidMismatch"
        elif not access[key]:
            differences[key] = "accessMismatch"
        elif syntax.get(key) != kind:
            differences[key] = "syntaxMismatch"
    return {"lastUpdated": revisions, "checked": len(VENDOR), "differences": differences}


def plain(raw):
    return raw.split(":", 1)[-1].strip().strip('"').strip()


def wire_type(raw):
    label = raw.partition(":")[0]
    return label if label in ("INTEGER", "Gauge32", "Counter32", "Counter64",
                              "STRING", "Hex-STRING", "Timeticks", "OID", "Unsigned32") else "other"


def measurement_format(raw):
    value = plain(raw)
    if value.lower() in ("n/a", "na", "unknown", "-", "none", "null", ""):
        return "missing"
    match = re.fullmatch(r"[+-]?(?:\d+(?:\.\d+)?|\.\d+)\s*(dBm|dB|%|°?C)?", value, re.I)
    if not match:
        return "other"
    return match[1].lower() if match[1] else "numeric"


def inventory(a):
    legacy = a.version == "1"
    report = {"probeVersion": PROBE_VERSION, "utc": utc(), "version": a.version, "mibAudit": a.audit,
              "maxRepetitions": None if legacy else a.repetitions,
              "scalars": {}, "groups": {}, "coreCandidate": False}
    if a.version == "3" and a.priv:
        report["privacyProtocol"] = a.priv
    excluded = a.audit["differences"] if a.audit else {}

    def scalar(name, oid):
        status, values = ("mibMismatch", {}) if name in excluded else read(a, [oid])
        report["scalars"][name] = status
        return plain(values[oid]) if status == "ok" else ""

    uptime = scalar("sysUpTime", U)
    model = scalar("sysObjectID", ID).lstrip(".")
    report["extenderBranch"] = bool(re.fullmatch(re.escape(FEX) + r"(?:\.\d+)+", model))
    if not report["extenderBranch"]:
        report["stop"] = ("Cannot confirm FortiExtender branch. Check sysObjectID, SNMP version, "
                          "client protocol support and access view. No vendor queries sent.")
        return report
    report["modelOID"] = model
    if a.identity_only:
        report.update(identityOnly=True, coreCandidate=None)
        return report
    if not a.interfaces_only:
        scalar("sysName", "1.3.6.1.2.1.1.5.0")
        values = {n: scalar(n, root + ".0") for n, (root, _) in SCALARS.items()}
        text = values["fextInfoModel"] + " " + values["fextInfoImage"]
        report["model101G"] = bool(re.search(r"(?:(?<!\d)101G|\bFXE11G)(?![A-Za-z0-9])", text, re.I)) if text.strip() else None
        fw = values["fextInfoImage"] + " " + values["fextInfoVERSION"]
        match = re.search(r"(?<![\d.])(\d{1,2}\.\d{1,2}\.\d{1,3})(?![\d.])", fw)
        report["firmwareVersion"] = match[1] if match else None
        build = re.search(r"\bbuild[ -]?(\d{1,6})\b", fw, re.I)
        report["firmwareBuild"] = build[1] if build else None
        report["withinPercentRange"] = {n: bool(re.fullmatch(r"\d{1,3}", values[n]) and int(values[n]) <= 100)
                                        for n in ("fextInfoCPUUsage", "fextInfoMemUsage")}

    # Discover modem/usage indexes only on the modem label columns. Read
    # individual metrics with exact GETs, avoiding walks across the LTE subtree.
    narrow = copy.copy(a)
    narrow.repetitions = 1
    data, columns = {}, {}
    formats = {}
    for group, names in GROUPS.items():
        if a.interfaces_only and any(name not in STANDARD for name in names):
            continue
        if legacy and group == "traffic":
            continue
        for name in names:
            if name in data:
                continue
            root = STANDARD[name] if name in STANDARD else VENDOR[name][0]
            anchor = ("fextInfoModemDataUsageModem" if name.startswith("fextInfoModemDataUsage")
                      else "fextInfoModemStatusModem" if name.startswith("fextInfoModemStatus") else None)
            found = {}
            if name in excluded:
                status = "mibMismatch"
            elif anchor and name != anchor:
                outcomes = set()
                for idx in data[anchor]:
                    oid = root + "." + idx
                    code, row = read(a, [oid])
                    outcomes.add(code)
                    if code == "ok":
                        found[idx] = row[oid]
                status = (next(iter(outcomes)) if len(outcomes) == 1 else
                          "partial" if outcomes else "noIndex")
            else:
                status, walked = read(narrow if anchor else a, [root], bulk=True)
                if status == "ok":
                    found = {k[len(root)+1:]: v for k, v in walked.items()}
                    if anchor and (len(found) > 32 or any(not re.fullmatch(r"\d{1,10}", idx) for idx in found)):
                        found, status = {}, "unexpectedIndex"
            data[name] = found
            columns[name] = [status, len(found), sorted({wire_type(v) for v in found.values()})]
            if group == "radio" or name.endswith(("Temperature", "Percentage", "SignalStrength")):
                formats[name] = sorted({measurement_format(v) for v in found.values()})
        ids = [set(data[n]) for n in names]
        common = (set.union(*ids) if group in ("speed", "labels") else set.intersection(*ids))
        report["groups"][group] = {"complete": len(common), "partial": len(set.union(*ids) - common),
                                    "columns": {n: columns[n] for n in names}}
    report["measurementFormats"] = formats
    coverage = interface_coverage(data)
    report["interfaces"] = coverage
    report["basicReadable"] = bool(uptime and coverage["state"])
    report["coreCandidate"] = bool(not legacy and report["basicReadable"]
                                   and coverage["stateAndQuality"])
    report["trafficCandidate"] = bool(not legacy and coverage["traffic"])
    if a.interfaces_only:
        report["interfacesOnly"] = True
        report["columnIssues"] = {name: result[0] for name, result in columns.items()
                                  if result[0] != "ok"}
        del report["groups"], report["measurementFormats"]
    return report


def interface_coverage(data):
    """Match columns by suffix. Never mix octet counters of different widths."""
    def indices(name, kind=None):
        return {index for index, raw in data.get(name, {}).items()
                if re.fullmatch(r"[1-9]\d*", index) and plain(raw).strip()
                and (kind is None or wire_type(raw) == kind)}

    state = indices("ifAdminStatus") & indices("ifOperStatus")
    quality = set.intersection(*(indices(n) for n in GROUPS["quality"]))
    hc = set.intersection(*(indices(n, "Counter64") for n in GROUPS["traffic"]))
    low = set.intersection(*(indices(n, "Counter32") for n in GROUPS["traffic32"])) - hc
    names, descr = indices("ifName"), indices("ifDescr")
    return {
        "state": len(state), "quality": len(quality), "stateAndQuality": len(state & quality),
        "stateLabels": {"ifName": len(state & names), "ifDescr": len((state - names) & descr),
                        "ifIndex": len(state - names - descr)},
        "traffic": len(hc | low), "counter64": len(hc), "counter32": len(low),
        "stateWithoutTraffic": len(state - hc - low),
        "trafficWithoutSpeed": len((hc | low) - indices("ifSpeed") - indices("ifHighSpeed")),
    }


def probe(a):
    result = inventory(a)
    print(json.dumps(result, indent=2))
    if "stop" in result:
        return 2
    if a.identity_only:
        return 0 if result["scalars"]["sysUpTime"] == "ok" else 1
    return 0 if result["basicReadable" if a.version == "1" else "coreCandidate"] else 1


def prompt_master_key(protocol, field):
    """Encode an SNMPv3 USM passphrase as a SHA-256 Ku for Net-SNMP."""
    secret = getpass.getpass(f"{protocol} {field} passphrase (hidden): ").encode("utf-8")
    field = field.capitalize()
    if len(secret) < 8:
        raise ValueError(f"{field} passphrase must be at least 8 bytes.")
    if any(c in secret for c in (0, 10, 13)):
        raise ValueError(f"{field} passphrase must be a single line without NUL bytes.")
    # RFC 3414 A.2 with SHA-256 (RFC 7860). Keep punctuation and spaces
    # out of the config parser. Net-SNMP handles engine-specific localization.
    size = 1 << 20
    whole, remainder = divmod(size, len(secret))
    digest = hashlib.sha256(secret * whole)
    digest.update(secret[:remainder])
    return "0x" + digest.hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--probe-version", action="version", version=PROBE_VERSION)
    p.add_argument("target", nargs="?", help="DNS name or IPv4 address with optional :port")
    p.add_argument("--version", choices=["1", "2", "2c", "3"], default="2c")
    p.add_argument("--ask-community", action="store_true", help="Prompt for the v1 or v2c read community")
    p.add_argument("--ask-v3", action="store_true", help="Prompt for v3 authPriv credentials (SHA-256)")
    p.add_argument("--priv", "--priv-protocol", choices=("AES128", "AES256"),
                   type=lambda s: s.upper().replace("AES-", "AES", 1),
                   help="SNMPv3 privacy protocol. Defaults to AES256 for --ask-v3, otherwise the client profile.")
    p.add_argument("--repetitions", type=int, default=5, choices=range(1, 26))
    p.add_argument("--timeout", type=int, default=3, choices=range(1, 11))
    p.add_argument("--retries", type=int, default=1, choices=range(0, 4))
    p.add_argument("--mibs", nargs=2, type=Path, metavar=("CORE", "EXTENDER"),
                   help="Compare the two local MIB files against the reference before polling")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--mib-only", action="store_true", help="Compare local MIBs without contacting any host")
    mode.add_argument("--interfaces-only", action="store_true",
                      help="Check standard interface labels, states, speeds and counters only after identity")
    mode.add_argument("--identity-only", action="store_true", help="Only GET sysUpTime and sysObjectID")
    p.add_argument("--source-ip", type=ipaddress.IPv4Address,
                   help="Local IPv4 for a prompted profile. Defaults to OS routing.")
    a = p.parse_args()
    if a.priv and (a.version != "3" or a.mib_only):
        p.error("--priv requires an SNMPv3 query with --version 3.")
    if a.ask_v3 and not a.priv:
        a.priv = "AES256"
    if a.version == "2":
        a.version = "2c"
    a.audit = None
    if a.mibs:
        try:
            a.audit = audit_mibs(*(path.read_text(encoding="utf-8-sig", errors="replace")
                                   for path in a.mibs))
        except (OSError, ValueError):
            p.error("Cannot read CORE then FORTIEXTENDER MIB. Check paths, module names and order.")
    if a.mib_only:
        if not a.audit:
            p.error("--mib-only requires --mibs CORE EXTENDER")
        print(json.dumps(a.audit, indent=2))
        return int(bool(a.audit["differences"]))
    if not a.target:
        p.error("Supply the device address or use --mib-only.")
    if a.source_ip and not (a.ask_community or a.ask_v3):
        p.error("Use --source-ip with a prompt or configure clientaddr in your own profile.")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*(?::[0-9]{1,5})?", a.target):
        p.error("Enter one IPv4 address or host name.")
    if ":" in a.target and not 1 <= int(a.target.split(":")[1]) <= 65535:
        p.error("Invalid port.")
    if a.ask_community and a.version == "3":
        p.error("Use --ask-v3 or a Net-SNMP authPriv profile for v3.")
    if a.ask_v3 and a.version != "3":
        p.error("--ask-v3 requires --version 3.")
    walker = "snmpwalk" if a.version == "1" else "snmpbulkwalk"
    required = ["snmpget"] if a.identity_only else ["snmpget", walker]
    if not all(shutil.which(x) for x in required):
        p.error("Install Net-SNMP client utilities.")
    a.client_env = dict(os.environ, LC_ALL="C", MIBS="")
    if not (a.ask_community or a.ask_v3):
        return probe(a)
    warnings.simplefilter("error", getpass.GetPassWarning)
    try:
        if a.ask_v3:
            user = getpass.getpass("SNMPv3 username (hidden): ")
            if not re.fullmatch(r"[a-zA-Z0-9_.@-]{1,32}", user):
                p.error("Use a protected profile for other username formats.")
            try:
                config = {"defSecurityName": user, "defAuthType": "SHA-256",
                          "defAuthMasterKey": prompt_master_key("SHA-256", "authentication"),
                          "defPrivMasterKey": prompt_master_key(f"AES-{a.priv[3:]}", "privacy")}
            except UnicodeError:
                p.error("Enter the passphrase in a UTF-8 terminal.")
            except ValueError as exc:
                p.error(str(exc))
        else:
            secret = getpass.getpass("SNMPv" + a.version + " read community (hidden): ")
            if not re.fullmatch(r"[A-Za-z0-9_@.!%+~:/=-]+", secret):
                p.error("Use a Net-SNMP profile for communities with special characters.")
            config = {"defCommunity": secret}
    except (getpass.GetPassWarning, EOFError):
        p.error("Use a private terminal or a Net-SNMP profile.")
    with tempfile.TemporaryDirectory(prefix="fex-") as directory:
        path = Path(directory) / "snmp.conf"
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            for key, value in config.items():
                f.write(key + " " + value + "\n")
            if a.source_ip:
                f.write("clientaddr " + str(a.source_ip) + "\n")
        a.client_env["SNMPCONFPATH"] = directory
        return probe(a)


if __name__ == "__main__":
    raise SystemExit(main())
