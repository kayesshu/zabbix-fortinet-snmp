#!/usr/bin/env python3
"""FortiAuthenticator SNMPv3 authPriv capability check. Reports only sanitized metadata."""

import argparse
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

PROBE_VERSION = "1.0.0"
AUTH = {"SHA256": "SHA-256"}
PRIV = {"AES256": "AES-256"}
U = "1.3.6.1.2.1.1.3.0"
ID = "1.3.6.1.2.1.1.2.0"
FAC = "1.3.6.1.4.1.12356.113"
USAGE = ("facSysCpuUsage", "facSysMemUsage", "facSysLogDiskUsage")
# Numeric OIDs without the scalar instance. Public reference LAST-UPDATED 201901170000Z.
VENDOR = {
    "facSysModel": (FAC + ".1.1", "DisplayString"),
    "facSysSerial": (FAC + ".1.2", "DisplayString"),
    "facSysVersion": (FAC + ".1.3", "DisplayString"),
    "facSysCpuUsage": (FAC + ".1.4", "Gauge32"),
    "facSysMemUsage": (FAC + ".1.5", "Gauge32"),
    "facSysLogDiskUsage": (FAC + ".1.6", "Gauge32"),
    "facHaCurrentStatus": (FAC + ".1.201.1", "FacHaState"),
    "facAuthUserCount": (FAC + ".1.202.1", "FnIndex"),
    "facAuthGroupCount": (FAC + ".1.202.2", "FnIndex"),
    "facFortiTokenCount": (FAC + ".1.202.3", "FnIndex"),
    "facAuthUsersRemaining": (FAC + ".1.202.4", "FnIndex"),
    "facAuthGroupRemaining": (FAC + ".1.202.5", "FnIndex"),
    "facFortiTokenRemaining": (FAC + ".1.202.6", "FnIndex"),
    "facRadiusNasCount": (FAC + ".1.202.7", "FnIndex"),
    "facRadiusNasRemaining": (FAC + ".1.202.8", "FnIndex"),
    "facUserCertificateCount": (FAC + ".1.202.9", "FnIndex"),
    "facRadiusLoginsTotal": (FAC + ".1.202.10", "FnIndex"),
    "facRadiusLogins5Mins": (FAC + ".1.202.11", "FnIndex"),
    "facRadiusFailuresTotal": (FAC + ".1.202.12", "FnIndex"),
    "facRadiusFailures5Mins": (FAC + ".1.202.13", "FnIndex"),
    "facRadiusAccountingTotal": (FAC + ".1.202.14", "FnIndex"),
    "facRadiusAccounting5Mins": (FAC + ".1.202.15", "FnIndex"),
    "facLdapLoginsTotal": (FAC + ".1.202.16", "FnIndex"),
    "facLdapLogins5Mins": (FAC + ".1.202.17", "FnIndex"),
    "facLdapFailuresTotal": (FAC + ".1.202.18", "FnIndex"),
    "facLdapFailures5Mins": (FAC + ".1.202.19", "FnIndex"),
    "facAuthEventsTotal": (FAC + ".1.202.20", "FnIndex"),
    "facAuthEvents5Mins": (FAC + ".1.202.21", "FnIndex"),
    "facAuthFailuresTotal": (FAC + ".1.202.22", "FnIndex"),
    "facAuthFailures5Mins": (FAC + ".1.202.23", "FnIndex"),
    "facRadiusProxyInTotal": (FAC + ".1.202.24", "FnIndex"),
    "facRadiusProxyOutTotal": (FAC + ".1.202.25", "FnIndex"),
    "facFssoUserCount": (FAC + ".1.202.26", "FnIndex"),
    "facFssoUserRemaining": (FAC + ".1.202.27", "FnIndex"),
    "facRaidStatus": (FAC + ".1.202.28", "INTEGER"),
}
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
    args = ["snmpbulkwalk", "-Cr" + str(a.repetitions)] if bulk else ["snmpget", "-Cf"]
    query = oids
    # Fixed version and security level even with an existing Net-SNMP profile.
    args += ["-v", "3", "-l", "authPriv", "-a", AUTH[a.auth], "-x", PRIV[a.priv],
             "-On", "-Oe", "-Ot", "-t", str(a.timeout), "-r", str(a.retries)]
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


def audit_mibs(core, authenticator):
    """Compare only selected OIDs, their syntax and access mode."""
    parents, syntax, access, revisions = {}, {}, {}, {}
    for module, raw in (("CORE", core), ("FORTIAUTHENTICATOR", authenticator)):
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
    listed = set(re.findall(r"(?m)^[ \t]*(fac[\w-]+)[ \t]+OBJECT-TYPE\b", authenticator))
    return {"additionalObjectCount": len(listed - set(VENDOR)), "lastUpdated": revisions, "checked": len(VENDOR), "differences": differences}


def plain(raw):
    return raw.split(":", 1)[-1].strip().strip('"').strip()


def wire_type(raw):
    label = raw.partition(":")[0]
    return label if label in ("INTEGER", "Gauge32", "Counter32", "Counter64",
                              "STRING", "Hex-STRING", "Timeticks", "OID", "Unsigned32") else "other"


def inventory(a):
    report = {"probeVersion": PROBE_VERSION, "utc": utc(), "version": "3",
              "mibAudit": a.audit, "scalars": {}, "types": {}, "coreCandidate": False,
              "maxRepetitions": a.repetitions}
    excluded = a.audit["differences"] if a.audit else {}
    report.update(securityLevel="authPriv", authenticationProtocol=a.auth, privacyProtocol=a.priv)

    def scalar(name, key):
        status, values = ("mibMismatch", {}) if name in excluded else read(a, [key])
        report["scalars"][name] = status
        if status != "ok":
            return ""
        report["types"][name] = wire_type(values[key])
        return plain(values[key])

    uptime = scalar("sysUpTime", U)
    model = scalar("sysObjectID", ID).lstrip(".")
    if not re.fullmatch(re.escape(FAC) + r"(?:\.[0-9]+)*", model):
        report["stop"] = "Cannot confirm FortiAuthenticator identity. No vendor queries sent."
        return report
    report.update(modelOID=model, modelBranch=model.startswith(FAC + ".100."))
    if a.identity_only:
        report.update(identityOnly=True, coreCandidate=None)
        return report
    if not a.interfaces_only:
        scalar("sysName", "1.3.6.1.2.1.1.5.0")
        values = {n: scalar(n, oid + ".0") for n, (oid, kind) in VENDOR.items()}
        fw = values["facSysVersion"]
        match = re.search(r"(?<![\d.])(\d{1,2}\.\d{1,2}\.\d{1,3})(?![\d.])", fw)
        build = re.search(r"\bbuild[ -]?(\d{1,6})\b", fw, re.I)
        report["firmwareVersion"] = match[1] if match else None
        report["firmwareBuild"] = build[1] if build else None
        report["vendorReadable"] = sum(report["scalars"][n] == "ok" for n in VENDOR)
        report["vendorChecked"] = len(VENDOR) - len(excluded)
        report["typeDifferences"] = {}
        for n, (_, kind) in VENDOR.items():
            expected = {"DisplayString": "STRING", "Gauge32": "Gauge32"}.get(kind, "INTEGER")
            actual = report["types"].get(n)
            if actual and actual != expected:
                report["typeDifferences"][n] = {"expected": expected, "returned": actual}
        # In-range values alone do not establish percentage units.
        report["inZeroToHundred"] = {
            n: (0 <= int(values[n]) <= 100 if re.fullmatch(r"[0-9]{1,14}", values[n]) else None)
            for n in USAGE
        }
        report["coreCandidate"] = bool(uptime and fw and
            values["facSysModel"] and all(re.fullmatch(r"[0-9]{1,14}", values[n]) for n in USAGE[:2]))
        if a.scalars_only:
            report["scalarsOnly"] = True
            return report
    data = {}
    report["columnIssues"] = {}
    for n, root in STANDARD.items():
        status, walk = read(a, [root], bulk=True)
        if status != "ok":
            report["columnIssues"][n] = status
            continue
        data[n] = {k[len(root)+1:]: v for k, v in walk.items()}
    report["interfaces"] = interface_coverage(data)
    report["interfaceCandidate"] = bool(report["interfaces"]["stateAndQuality"])
    report["trafficCandidate"] = bool(report["interfaces"]["traffic"])
    if a.interfaces_only:
        report.update(interfacesOnly=True, coreCandidate=None)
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


def matches_pilot(r):
    """Compare the full result with the six-interface VM baseline."""
    i = r["interfaces"]
    return (r["coreCandidate"] and r["modelOID"] == FAC + ".100.101"
            and r["firmwareVersion"] == "8.0.5" and r["firmwareBuild"] == "0235"
            and r["vendorReadable"] == 35 and r["scalars"]["sysName"] == "ok"
            and not r["typeDifferences"] and all(r["inZeroToHundred"].values())
            and not r["columnIssues"] and i["stateLabels"]["ifName"] == 6
            and all(i[k] == 6 for k in ("state", "quality", "stateAndQuality", "traffic", "counter64"))
            and i["stateWithoutTraffic"] == i["trafficWithoutSpeed"] == 0)


def probe(a):
    result = inventory(a)
    if "stop" not in result and not (a.identity_only or a.scalars_only or a.interfaces_only):
        result["matchesPilot"] = matches_pilot(result)
    print(json.dumps(result, indent=2))
    if "stop" in result:
        return 2
    if a.identity_only:
        return 0 if result["scalars"]["sysUpTime"] == "ok" else 1
    if a.interfaces_only:
        return 0 if result["interfaceCandidate"] else 1
    return 0 if result.get("matchesPilot", result["coreCandidate"]) else 1


def prompt_master_key(protocol, field, auth):
    """Encode an SNMPv3 USM passphrase as a Ku for Net-SNMP."""
    secret = getpass.getpass(f"{protocol} {field} passphrase (hidden): ").encode("utf-8")
    field = field.capitalize()
    if len(secret) < 8:
        raise ValueError(f"{field} passphrase must be at least 8 bytes.")
    if any(c in secret for c in (0, 10, 13)):
        raise ValueError(f"{field} passphrase must be a single line without NUL bytes.")
    # RFC 3414 A.2 and RFC 7860. Keep punctuation and spaces
    # out of the config parser. Net-SNMP handles engine-specific localization.
    size = 1 << 20
    whole, remainder = divmod(size, len(secret))
    digest = hashlib.new(auth.lower(), secret * whole)
    digest.update(secret[:remainder])
    return "0x" + digest.hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--probe-version", action="version", version=PROBE_VERSION)
    p.add_argument("target", nargs="?", help="DNS name or IPv4 address with optional :port")
    p.add_argument("--version", choices=["3"], default="3", help="Only SNMPv3 is permitted")
    p.add_argument("--ask-v3", action="store_true", help="Prompt privately instead of using a Net-SNMP profile")
    p.add_argument("--auth", choices=tuple(AUTH), default="SHA256", type=lambda s: s.upper().replace("SHA-", "SHA", 1),
                   help="Only SHA-256 is permitted")
    p.add_argument("--priv", "--priv-protocol", choices=tuple(PRIV), default="AES256",
                   type=lambda s: s.upper().replace("AES-", "AES", 1),
                   help="Only AES-256 is permitted")
    p.add_argument("--repetitions", type=int, default=5, choices=range(1, 26))
    p.add_argument("--timeout", type=int, default=3, choices=range(1, 11))
    p.add_argument("--retries", type=int, default=1, choices=range(0, 4))
    p.add_argument("--mibs", nargs=2, type=Path, metavar=("CORE", "FAC"),
                   help="Compare the two local MIB files against the reference before polling")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--mib-only", action="store_true", help="Compare local MIBs without contacting any host")
    mode.add_argument("--scalars-only", action="store_true", help="Skip interface walks")
    mode.add_argument("--interfaces-only", action="store_true",
                      help="Check standard interface labels, states, speeds and counters only after identity")
    mode.add_argument("--identity-only", action="store_true", help="Only GET sysUpTime and sysObjectID")
    p.add_argument("--source-ip", type=ipaddress.IPv4Address,
                   help="Local IPv4 for a prompted profile. Defaults to OS routing.")
    a = p.parse_args()
    a.audit = None
    if a.mibs:
        try:
            a.audit = audit_mibs(*(path.read_text(encoding="utf-8-sig", errors="replace")
                                   for path in a.mibs))
        except (OSError, ValueError):
            p.error("Cannot read CORE then FORTIAUTHENTICATOR MIB. Check paths, module names and order.")
    if a.mib_only:
        if not a.audit:
            p.error("--mib-only requires --mibs CORE FAC")
        print(json.dumps(a.audit, indent=2))
        return int(bool(a.audit["differences"]))
    if not a.target:
        p.error("Supply the device address or use --mib-only.")
    if not a.auth or not a.priv:
        p.error("Supply --auth and --priv matching the configured SNMPv3 user. No automatic fallback.")
    if a.source_ip and not a.ask_v3:
        p.error("Use --source-ip with a prompt or configure clientaddr in your own profile.")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*(?::[0-9]{1,5})?", a.target):
        p.error("Enter one IPv4 address or host name.")
    if ":" in a.target and not 1 <= int(a.target.split(":")[1]) <= 65535:
        p.error("Invalid port.")
    required = ["snmpget"] if a.identity_only or a.scalars_only else ["snmpget", "snmpbulkwalk"]
    if not all(shutil.which(x) for x in required):
        p.error("Install Net-SNMP client utilities.")
    a.client_env = dict(os.environ, LC_ALL="C", MIBS="")
    if not a.ask_v3:
        return probe(a)
    warnings.simplefilter("error", getpass.GetPassWarning)
    try:
        user = getpass.getpass("SNMPv3 username (hidden): ")
        if not re.fullmatch(r"[a-zA-Z0-9_.@-]{1,32}", user):
            p.error("Use a protected profile for other username formats.")
        config = {"defSecurityName": user, "defAuthType": AUTH[a.auth],
                  "defAuthMasterKey": prompt_master_key(a.auth, "authentication", a.auth),
                  "defPrivMasterKey": prompt_master_key(a.priv, "privacy", a.auth)}
    except UnicodeError:
        p.error("Enter the passphrase in a UTF-8 terminal.")
    except ValueError as exc:
        p.error(str(exc))
    except (getpass.GetPassWarning, EOFError):
        p.error("Use a private terminal or a Net-SNMP profile.")
    with tempfile.TemporaryDirectory(prefix="fortiauth-") as directory:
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
