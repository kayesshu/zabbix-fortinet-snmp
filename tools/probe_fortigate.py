#!/usr/bin/env python3
"""FortiGate direct SNMP inventory. Outputs only statuses, counts and format checks."""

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

U = "1.3.6.1.2.1.1.3.0"
ID = "1.3.6.1.2.1.1.2.0"
# Base OIDs, without the .0 scalar instance. No OID comes from user-supplied files.
VENDOR = {
    "fgSysRebootReason": ("1.3.6.1.4.1.12356.101.4.1.23", "DisplayString"),
    "fgSysFreeMemUsage": ("1.3.6.1.4.1.12356.101.4.1.36", "Gauge32"),
    "fgSysFreeableMemUsage": ("1.3.6.1.4.1.12356.101.4.1.37", "Gauge32"),
    "fgSysSesRate30": ("1.3.6.1.4.1.12356.101.4.1.13", "Gauge32"),
    "fgSysSesRate60": ("1.3.6.1.4.1.12356.101.4.1.14", "Gauge32"),
    "fgSysSes6Rate1": ("1.3.6.1.4.1.12356.101.4.1.16", "Gauge32"),
    "fgSysNpuSesRate1": ("1.3.6.1.4.1.12356.101.4.1.25", "Gauge32"),
    "fgSysNpuSes6Count": ("1.3.6.1.4.1.12356.101.4.1.29", "Gauge32"),
    "fgSysVersionAv": ("1.3.6.1.4.1.12356.101.4.2.1", "DisplayString"),
    "fgSysVersionIps": ("1.3.6.1.4.1.12356.101.4.2.2", "DisplayString"),
    "fgSysVersionAvEt": ("1.3.6.1.4.1.12356.101.4.2.3", "DisplayString"),
    "fgSysVersionIpsEt": ("1.3.6.1.4.1.12356.101.4.2.4", "DisplayString"),
    "fgProcessorType": ("1.3.6.1.4.1.12356.101.4.4.2.1.4", "AutonomousType"),
    "fgProcessorUsage": ("1.3.6.1.4.1.12356.101.4.4.2.1.2", "Gauge32"),
    "fgProcessorUsage5sec": ("1.3.6.1.4.1.12356.101.4.4.2.1.3", "Gauge32"),
    "fgProcessorUserUsage": ("1.3.6.1.4.1.12356.101.4.4.2.1.9", "Gauge32"),
    "fgProcessorSysUsage": ("1.3.6.1.4.1.12356.101.4.4.2.1.10", "Gauge32"),
    "fgProcessorPktRxCount": ("1.3.6.1.4.1.12356.101.4.4.2.1.6", "Counter64"),
    "fgProcessorPktTxCount": ("1.3.6.1.4.1.12356.101.4.4.2.1.7", "Counter64"),
    "fgProcessorPktDroppedCount": ("1.3.6.1.4.1.12356.101.4.4.2.1.8", "Counter64"),
    "fgProcessorPktTxDroppedCount": ("1.3.6.1.4.1.12356.101.4.4.2.1.11", "Counter64"),
    "fgNPUSessionCount": ("1.3.6.1.4.1.12356.101.20.2.1.1.3", "Gauge32"),
    "fgNPUSessionTblSize": ("1.3.6.1.4.1.12356.101.20.2.1.1.2", "Gauge32"),
    "fgIntfEntEstUpBandwidth": ("1.3.6.1.4.1.12356.101.7.2.1.1.2", "Unsigned32"),
    "fgIntfEntEstDownBandwidth": ("1.3.6.1.4.1.12356.101.7.2.1.1.3", "Unsigned32"),
    "fgIntfEntMeaUpBandwidth": ("1.3.6.1.4.1.12356.101.7.2.1.1.4", "Unsigned32"),
    "fgIntfEntMeaDownBandwidth": ("1.3.6.1.4.1.12356.101.7.2.1.1.5", "Unsigned32"),
    "fgVWLHealthCheckLinkUsedBandwidthIn": ("1.3.6.1.4.1.12356.101.4.9.2.1.15", "Counter32"),
    "fgVWLHealthCheckLinkUsedBandwidthOut": ("1.3.6.1.4.1.12356.101.4.9.2.1.16", "Counter32"),
    "fgVWLHealthCheckLinkUsedBandwidthBi": ("1.3.6.1.4.1.12356.101.4.9.2.1.17", "Counter32"),
    "fgVWLHealthCheckLinkBandwidthBi": ("1.3.6.1.4.1.12356.101.4.9.2.1.13", "Counter32"),
    "fgVWLHealthCheckLinkMOS": ("1.3.6.1.4.1.12356.101.4.9.2.1.19", "DisplayString"),
    "fgVWLHealthCheckLinkMOSCodec": ("1.3.6.1.4.1.12356.101.4.9.2.1.18", "DisplayString"),
    "fgIpsCritSevDetections": ("1.3.6.1.4.1.12356.101.9.2.1.1.3", "Counter32"),
    "fgIpsHighSevDetections": ("1.3.6.1.4.1.12356.101.9.2.1.1.4", "Counter32"),
    "fgIpsMedSevDetections": ("1.3.6.1.4.1.12356.101.9.2.1.1.5", "Counter32"),
    "fgIpsLowSevDetections": ("1.3.6.1.4.1.12356.101.9.2.1.1.6", "Counter32"),
    "fgIpsInfoSevDetections": ("1.3.6.1.4.1.12356.101.9.2.1.1.7", "Counter32"),
    "fgIpsSignatureDetections": ("1.3.6.1.4.1.12356.101.9.2.1.1.8", "Counter32"),
    "fgIpsAnomalyDetections": ("1.3.6.1.4.1.12356.101.9.2.1.1.9", "Counter32"),

    "fgt90g": ("1.3.6.1.4.1.12356.101.1.942", "-"),
    "fnSysSerial": ("1.3.6.1.4.1.12356.100.1.1.1", "DisplayString"),
    "fgSysVersion": ("1.3.6.1.4.1.12356.101.4.1.1", "DisplayString"),
    "fgSysCpuUsage": ("1.3.6.1.4.1.12356.101.4.1.3", "Gauge32"),
    "fgSysMemUsage": ("1.3.6.1.4.1.12356.101.4.1.4", "Gauge32"),
    "fgSysMemCapacity": ("1.3.6.1.4.1.12356.101.4.1.5", "Gauge32"),
    "fgSysSesCount": ("1.3.6.1.4.1.12356.101.4.1.8", "Gauge32"),
    "fgSysSesRate1": ("1.3.6.1.4.1.12356.101.4.1.11", "Gauge32"),
    "fgSysSesRate10": ("1.3.6.1.4.1.12356.101.4.1.12", "Gauge32"),
    "fgSysSes6Count": ("1.3.6.1.4.1.12356.101.4.1.15", "Gauge32"),
    "fgSysUpTime": ("1.3.6.1.4.1.12356.101.4.1.20", "Counter64"),
    "fgSysDiskUsage": ("1.3.6.1.4.1.12356.101.4.1.6", "Gauge32"),
    "fgSysDiskCapacity": ("1.3.6.1.4.1.12356.101.4.1.7", "Gauge32"),
    "fgSysNpuSesCount": ("1.3.6.1.4.1.12356.101.4.1.24", "Gauge32"),
    "fgHwSensorCount": ("1.3.6.1.4.1.12356.101.4.3.1", "Integer32"),
    "fgVpnTunnelUpCount": ("1.3.6.1.4.1.12356.101.12.1.1", "Integer32"),
    "fgVWLHealthCheckLinkNumber": ("1.3.6.1.4.1.12356.101.4.9.1", "Integer32"),
    "fgLicContractCount": ("1.3.6.1.4.1.12356.101.4.6.3.1.1", "Integer32"),
    "fgVWLHealthCheckLinkName": ("1.3.6.1.4.1.12356.101.4.9.2.1.2", "DisplayString"),
    "fgVWLHealthCheckLinkSeq": ("1.3.6.1.4.1.12356.101.4.9.2.1.3", "Gauge32"),
    "fgVWLHealthCheckLinkIfName": ("1.3.6.1.4.1.12356.101.4.9.2.1.14", "DisplayString"),
    "fgVWLHealthCheckLinkState": ("1.3.6.1.4.1.12356.101.4.9.2.1.4", "INTEGER"),
    "fgVWLHealthCheckLinkLatency": ("1.3.6.1.4.1.12356.101.4.9.2.1.5", "DisplayString"),
    "fgVWLHealthCheckLinkJitter": ("1.3.6.1.4.1.12356.101.4.9.2.1.6", "DisplayString"),
    "fgVWLHealthCheckLinkPacketLoss": ("1.3.6.1.4.1.12356.101.4.9.2.1.9", "DisplayString"),
    "fgVWLHealthCheckLinkPacketSend": ("1.3.6.1.4.1.12356.101.4.9.2.1.7", "Counter64"),
    "fgVWLHealthCheckLinkPacketRecv": ("1.3.6.1.4.1.12356.101.4.9.2.1.8", "Counter64"),
    "fgVWLHealthCheckLinkBandwidthIn": ("1.3.6.1.4.1.12356.101.4.9.2.1.11", "Counter32"),
    "fgVWLHealthCheckLinkBandwidthOut": ("1.3.6.1.4.1.12356.101.4.9.2.1.12", "Counter32"),
    "fgHwSensorEntName": ("1.3.6.1.4.1.12356.101.4.3.2.1.2", "DisplayString"),
    "fgHwSensorEntValue": ("1.3.6.1.4.1.12356.101.4.3.2.1.3", "DisplayString"),
    "fgHwSensorEntAlarmStatus": ("1.3.6.1.4.1.12356.101.4.3.2.1.4", "INTEGER"),
    "fgVpnTunEntPhase1Name": ("1.3.6.1.4.1.12356.101.12.2.2.1.2", "DisplayString"),
    "fgVpnTunEntPhase2Name": ("1.3.6.1.4.1.12356.101.12.2.2.1.3", "DisplayString"),
    "fgVpnTunEntStatus": ("1.3.6.1.4.1.12356.101.12.2.2.1.20", "INTEGER"),
    "fgVpnTunEntInOctets": ("1.3.6.1.4.1.12356.101.12.2.2.1.18", "Counter64"),
    "fgVpnTunEntOutOctets": ("1.3.6.1.4.1.12356.101.12.2.2.1.19", "Counter64"),
    "fgLicContractDesc": ("1.3.6.1.4.1.12356.101.4.6.3.1.2.1.1", "DisplayString"),
    "fgLicContractExpiry": ("1.3.6.1.4.1.12356.101.4.6.3.1.2.1.2", "DisplayString"),
    "fgAvVirusDetected": ("1.3.6.1.4.1.12356.101.8.2.1.1.1", "Counter32"),
    "fgAvVirusBlocked": ("1.3.6.1.4.1.12356.101.8.2.1.1.2", "Counter32"),
    "fgIpsIntrusionsDetected": ("1.3.6.1.4.1.12356.101.9.2.1.1.1", "Counter32"),
    "fgIpsIntrusionsBlocked": ("1.3.6.1.4.1.12356.101.9.2.1.1.2", "Counter32"),
}
SCALARS = (
    "fgSysRebootReason",
    "fgSysFreeMemUsage",
    "fgSysFreeableMemUsage",
    "fgSysSesRate30",
    "fgSysSesRate60",
    "fgSysSes6Rate1",
    "fgSysNpuSesRate1",
    "fgSysNpuSes6Count",
    "fgSysVersionAv",
    "fgSysVersionIps",
    "fgSysVersionAvEt",
    "fgSysVersionIpsEt",

    "fnSysSerial",
    "fgSysVersion",
    "fgSysCpuUsage",
    "fgSysMemUsage",
    "fgSysMemCapacity",
    "fgSysSesCount",
    "fgSysSesRate1",
    "fgSysSesRate10",
    "fgSysSes6Count",
    "fgSysUpTime",
    "fgSysDiskUsage",
    "fgSysDiskCapacity",
    "fgSysNpuSesCount",
    "fgHwSensorCount",
    "fgVpnTunnelUpCount",
    "fgVWLHealthCheckLinkNumber",
    "fgLicContractCount",
)
STANDARD = {
    "ifAlias": "1.3.6.1.2.1.31.1.1.1.18",
    "ifType": "1.3.6.1.2.1.2.2.1.3",
    "ifDescr": "1.3.6.1.2.1.2.2.1.2",
    "dot3StatsDuplexStatus": "1.3.6.1.2.1.10.7.2.1.19",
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
    "processorLoad": ["fgProcessorType", "fgProcessorUsage", "fgProcessorUsage5sec", "fgProcessorUserUsage", "fgProcessorSysUsage"],
    "processorPackets": ["fgProcessorType", "fgProcessorPktRxCount", "fgProcessorPktTxCount", "fgProcessorPktDroppedCount", "fgProcessorPktTxDroppedCount"],
    "npuSessions": ["fgNPUSessionCount", "fgNPUSessionTblSize"],
    "estimated": ["ifName", "fgIntfEntEstUpBandwidth", "fgIntfEntEstDownBandwidth"],
    "measured": ["ifName", "fgIntfEntMeaUpBandwidth", "fgIntfEntMeaDownBandwidth"],
    "interfaceDetails": ["ifName", "ifType", "ifDescr", "ifAlias"],
    "duplex": ["ifName", "dot3StatsDuplexStatus"],
    "sdwanUsed": ["fgVWLHealthCheckLinkUsedBandwidthIn", "fgVWLHealthCheckLinkUsedBandwidthOut", "fgVWLHealthCheckLinkUsedBandwidthBi"],
    "sdwanBi": ["fgVWLHealthCheckLinkBandwidthBi"],
    "sdwanVoice": ["fgVWLHealthCheckLinkMOS", "fgVWLHealthCheckLinkMOSCodec"],
    "ipsSeverity": ["fgIpsCritSevDetections", "fgIpsHighSevDetections", "fgIpsMedSevDetections", "fgIpsLowSevDetections", "fgIpsInfoSevDetections"],
    "ipsMethod": ["fgIpsSignatureDetections", "fgIpsAnomalyDetections"],

    "state": ["ifName", "ifAdminStatus", "ifOperStatus"],
    "traffic": ["ifName", "ifHCInOctets", "ifHCOutOctets", "ifHighSpeed"],
    "traffic32": ["ifName", "ifInOctets", "ifOutOctets", "ifSpeed"],
    "quality": ["ifName", "ifInErrors", "ifOutErrors", "ifInDiscards", "ifOutDiscards"],
    "sdwan": ["fgVWLHealthCheckLinkName", "fgVWLHealthCheckLinkSeq", "fgVWLHealthCheckLinkIfName", "fgVWLHealthCheckLinkState"],
    "sdwanQuality": ["fgVWLHealthCheckLinkLatency", "fgVWLHealthCheckLinkJitter", "fgVWLHealthCheckLinkPacketLoss"],
    "sdwanPackets": ["fgVWLHealthCheckLinkPacketSend", "fgVWLHealthCheckLinkPacketRecv"],
    "sdwanBandwidth": ["fgVWLHealthCheckLinkBandwidthIn", "fgVWLHealthCheckLinkBandwidthOut"],
    "sensors": ["fgHwSensorEntName", "fgHwSensorEntValue", "fgHwSensorEntAlarmStatus"],
    "ipsec": ["fgVpnTunEntPhase1Name", "fgVpnTunEntPhase2Name", "fgVpnTunEntStatus", "fgVpnTunEntInOctets", "fgVpnTunEntOutOctets"],
    "contracts": ["fgLicContractDesc", "fgLicContractExpiry"],
    "antivirus": ["fgAvVirusDetected", "fgAvVirusBlocked"],
    "ips": ["fgIpsIntrusionsDetected", "fgIpsIntrusionsBlocked"],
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


def audit_mibs(core, gate):
    """Check selected simple parent/arc definitions, never interpret MIB text as code."""
    parents, syntax, revisions = {}, {}, {}
    for module, raw in (("CORE", core), ("FORTIGATE", gate)):
        raw = re.sub(r"--[^\n]*", "", raw)
        if not re.search(r"(?m)^\s*FORTINET-" + module + r"-MIB\s+DEFINITIONS\b", raw):
            raise ValueError("wrong module")
        stamp = re.search(r'LAST-UPDATED\s+"(\d{10,12}Z)"', raw)
        revisions[module] = stamp[1] if stamp else None
        # Fortinet modules use a single named parent and a numeric last arc.
        for m in re.finditer(
            r"(?m)^([a-z]\w*)[ \t]+(?:OBJECT IDENTIFIER|OBJECT-TYPE|MODULE-IDENTITY)\b"
            r"((?:(?!::=)[\s\S])*?)::=\s*\{\s*(\w+)\s+(\d+)\s*\}", raw
        ):
            parents[m[1]] = (m[3], m[4])
            kind = re.search(r"\bSYNTAX\s+([\w-]+)", m[2])
            syntax[m[1]] = kind[1] if kind else "-"
    differences, changed = {}, {}
    for key, (oid, kind) in VENDOR.items():
        name, arcs = key, []
        while name in parents and len(arcs) < 32:
            name, arc = parents[name]
            arcs.insert(0, arc)
        if name != "enterprises":
            differences[key] = "unresolved"
        elif "1.3.6.1.4.1." + ".".join(arcs) != oid:
            differences[key] = "oidMismatch"
        elif syntax.get(key) != kind:
            # Newer FortiOS MIBs represent available kbps as a gauge.
            if not (key.startswith("fgVWLHealthCheckLink") and "Bandwidth" in key
                    and kind == "Counter32" and syntax.get(key) == "Gauge32"):
                differences[key] = "syntaxMismatch"
            # Only emit known type tokens, even if a local MIB contains unusual text.
            known = {"Counter32", "Counter64", "Gauge32", "Gauge64", "Unsigned32",
                     "Integer32", "INTEGER", "DisplayString", "OCTET", "CounterBasedGauge64",
                     "Opaque", "Float", "TimeTicks", "BITS"}
            observed = syntax.get(key)
            changed[key] = {"reference": kind, "local": observed if observed in known else "other"}
    return {"lastUpdated": revisions, "checked": len(VENDOR), "differences": differences,
            "changedSyntax": changed}


def plain(raw):
    return raw.split(":", 1)[-1].strip().strip('"').strip()


def wire_type(raw):
    label = raw.partition(":")[0]
    return label if label in ("INTEGER", "Gauge32", "Counter32", "Counter64",
                              "STRING", "Hex-STRING", "Timeticks", "OID", "Unsigned32") else "other"


def quality_format(raw, loss):
    match = re.fullmatch(r"(\d+(?:\.\d+)?|\.\d+)\s*(%|ms)?", plain(raw), re.I)
    if not match:
        return "other"
    suffix = (match[2] or "").lower()
    if suffix and suffix != ("%" if loss else "ms"):
        return "other"
    if loss and float(match[1]) > 100:
        return "outOfRange"
    return "withUnit" if suffix else "numeric"


def summarize_sdwan(data, count):
    names = GROUPS["sdwan"]
    states = {k: plain(v) for k, v in data[names[3]].items()}
    common = set.intersection(*(set(data[n]) for n in names))
    valid = {k for k in common if states[k] in ("0", "1", "2")
             and re.fullmatch(r"[1-9]\d{0,2}", plain(data[names[1]][k]))
             and int(plain(data[names[1]][k])) <= 255}
    quality = set(valid)
    formats = {}
    for n in GROUPS["sdwanQuality"]:
        modes = {k: quality_format(v, n.endswith("PacketLoss")) for k, v in data[n].items()}
        formats[n] = {m: list(modes.values()).count(m) for m in sorted(set(modes.values()))}
        quality &= {k for k, mode in modes.items() if mode in ("numeric", "withUnit")}
    alive = {k for k in valid if states[k] == "0"}
    expected = int(count) if re.fullmatch(r"\d{1,9}", count) else None
    return {
        "advertisedRows": expected, "usableLinks": len(valid),
        "alive": len(alive), "dead": sum(states[k] == "1" for k in valid),
        "unavailable": sum(states[k] == "2" for k in valid),
        "unknownState": sum(v not in ("0", "1", "2") for v in states.values()),
        "distinctChecks": len({plain(data[names[0]][k]) for k in valid}),
        "distinctMembers": len({plain(data[names[1]][k]) for k in valid}),
        "qualityFormats": formats, "usableQualityRows": len(quality),
        "aliveMissingQuality": len(alive - quality),
        "allLinksCovered": bool(valid) and expected == len(valid)
            and all(set(data[n]) == valid for n in names),
    }


def inventory(a):
    legacy = a.version == "1"
    report = {"utc": utc(), "version": a.version, "maxRepetitions": None if legacy else a.repetitions,
              "walkMethod": "GETNEXT" if legacy else "GETBULK",
              "mibAudit": a.audit, "scalars": {}, "groups": {}, "coreCandidate": False}
    if a.version == "3" and getattr(a, "priv", None):
        report["privacyProtocol"] = a.priv
    differences = a.audit["differences"] if a.audit else {}

    def scalar(name, oid):
        if legacy and name in VENDOR and VENDOR[name][1] == "Counter64":
            report["scalars"][name] = "requiresV2OrV3"
            return ""
        if name in differences:
            report["scalars"][name] = "mibMismatch"
            return ""
        status, rows = read(a, [oid])
        report["scalars"][name] = status
        return plain(rows[oid]) if status == "ok" else ""

    scalar("sysUpTime", U)
    model = scalar("sysObjectID", ID).lstrip(".")
    report["fg90g"] = model == VENDOR["fgt90g"][0] if model else None
    if not model:
        if "privacyProtocol" in report["scalars"].values():
            report["stop"] = ("Net-SNMP rejected the privacy protocol. Check snmpget -h and "
                              "snmpbulkwalk -h for support on this poller.")
        elif all(s in ("timeout", "processTimeout") for s in report["scalars"].values()):
            report["stop"] = ("Both standard GETs timed out. Model unknown. Verify target, UDP port, "
                              "poller source, interface SNMP access and community query permissions.")
        else:
            report["stop"] = "No readable sysObjectID. Check the SNMP access view and client profile."
        return report
    if not model.startswith("1.3.6.1.4.1.12356.101."):
        report["stop"] = "Cannot confirm FortiGate sysObjectID. Check the SNMP view and client profile."
        return report
    if not report["fg90g"] or "fgt90g" in differences:
        report["stop"] = "Expected FG-90G model identifier could not be verified."
        return report

    if a.identity_only:
        report["identityOnly"] = True
        report["coreCandidate"] = None
        return report

    values = {n: scalar(n, VENDOR[n][0] + ".0") for n in SCALARS}
    report["firmwareMatches769"] = bool(re.search(r"(?<![\d.])7\.6\.9(?![\d.])", values["fgSysVersion"]))
    capacity = values["fgSysDiskCapacity"]
    report["diskCapacityPositive"] = bool(re.fullmatch(r"[1-9]\d*", capacity)) if capacity else None

    data, columns = {}, {}
    for group, names in GROUPS.items():
        if group == ("traffic" if legacy else "traffic32"):
            continue
        for name in names:
            if name in columns:
                continue
            root = STANDARD[name] if name in STANDARD else VENDOR[name][0]
            if name in differences:
                status, rows = "mibMismatch", {}
            elif legacy and name in VENDOR and VENDOR[name][1] == "Counter64":
                status, rows = "requiresV2OrV3", {}
            else:
                status, rows = read(a, [root], bulk=True)
            data[name] = {k[len(root)+1:]: v for k, v in rows.items()} if status == "ok" else {}
            columns[name] = [status, len(data[name]), sorted({wire_type(v) for v in data[name].values()})]
        indexes = [set(data[n]) for n in names]
        common = set.intersection(*indexes)
        report["groups"][group] = {
            "complete": len(common), "partial": len(set.union(*indexes) - common),
            "columns": {n: columns[n] for n in names},
        }
    # No device labels or raw readings in the report. Keep optional rows independent.
    types = {}
    for raw in data["fgProcessorType"].values():
        match = re.fullmatch(r"\.?1\.3\.6\.1\.4\.1\.12356\.101\.4\.4\.3\.(\d+)", plain(raw))
        number = match[1] if match else ""
        label = {"9": "NP6Lite", "10": "NP7", "11": "NP6XLite", "12": "NP7Lite"}.get(number, "other")
        types[label] = types.get(label, 0) + 1
    report["processorTypes"] = types
    report["sdwan"] = summarize_sdwan(data, values["fgVWLHealthCheckLinkNumber"])
    report["basicReadable"] = (
        all(report["scalars"][n] == "ok" for n in
            ("sysUpTime", "fgSysVersion", "fgSysCpuUsage", "fgSysMemUsage", "fgSysSesCount"))
        and all(report["groups"][g]["complete"] for g in ("state", "traffic32" if legacy else "traffic", "quality"))
    )
    report["coreCandidate"] = (
        not legacy and report["basicReadable"]
        and all(columns[n][2] == ["Counter64"] for n in ("ifHCInOctets", "ifHCOutOctets"))
    )
    return report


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
    p.add_argument("--mibs", nargs=2, type=Path, metavar=("CORE", "GATE"),
                   help="Compare the two local MIB files against the reference before polling")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--mib-only", action="store_true", help="Compare local MIBs without contacting any host")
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
            p.error("Cannot read CORE then FORTIGATE MIB. Check paths, module names and order.")
    if a.mib_only:
        if not a.audit:
            p.error("--mib-only requires --mibs CORE GATE")
        print(json.dumps(a.audit, indent=2))
        return 0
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
    with tempfile.TemporaryDirectory(prefix="fgt-") as directory:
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
