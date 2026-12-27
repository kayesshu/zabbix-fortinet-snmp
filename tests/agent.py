"""Small deterministic SNMPv2c test agent. Loopback only. No physical device data."""

import argparse
import bisect
import socket
import time
from pathlib import Path
from pyasn1.codec.ber import encoder, decoder
from pysnmp.proto.api import v2c as v


def oid(s):
    return tuple(map(int, s.split(".")))


def data(elapsed, sparse=False, fault=False, core=False):
    base = "1.3.6.1.2.1."
    forti = "1.3.6.1.4.1.12356.106."
    rows = {
        oid(base + "1.3.0"): v.TimeTicks(int(100 * elapsed)),
        oid(base + "1.2.0"): v.ObjectIdentifier(oid(forti + "1.9999")),
    }
    for i, val in enumerate(
        [v.OctetString("synthetic v7"), v.Gauge32(23), v.Gauge32(250000), v.Gauge32(1000000)], 1
    ):
        rows[oid(forti + "4.1." + str(i) + ".0")] = val
    for port in (1, 2, 8, 21, 100):
        suffix = "." + str(port)
        for col, val in {
            1: v.OctetString("port" + str(port)),
            6: v.Counter64(int(1e12 + elapsed * 125000)),
            10: v.Counter64(int(2e12 + elapsed * 250000)),
            15: v.Gauge32(10000),
        }.items():
            if sparse and port == 100 and col == 10:
                continue
            rows[oid(base + "31.1.1.1." + str(col) + suffix)] = val
        for col in (7, 8, 13, 14, 19, 20):
            val = v.Integer(2 if fault and port == 1 and col == 8 else 1)
            if col >= 13:
                val = v.Counter32(int(elapsed * 0.1))
            rows[oid(base + "2.2.1." + str(col) + suffix)] = val
    if core:
        return rows
    for idx in ("1.1", "1.8", "2.1"):
        rows[oid(base + "105.1.1.1.6." + idx)] = v.Integer(4 if fault and idx == "2.1" else 3)
    for idx in ("1", "2"):
        rows[oid(base + "105.1.3.1.1.2." + idx)] = v.Gauge32(100)
        rows[oid(base + "105.1.3.1.1.4." + idx)] = v.Gauge32(45)
    for idx, sensor in [
        (7, (8, 9, 1, 365, 1)),
        (9, (10, 9, 0, 1800, 1)),
        (10, (8, 8, 0, -3000, 1)),
    ]:
        for col, val in enumerate(sensor, 1):
            rows[oid(base + "99.1.1.1." + str(col) + "." + str(idx))] = v.Integer(val)
    for idx, kind in [("21", 6), ("32", 7), ("41", 3)]:
        rows[oid(base + "47.1.1.1.1.5." + idx)] = v.Integer(kind)
        rows[oid(base + "131.1.1.1.3." + idx)] = v.Integer(3)
    rows[oid(base + "17.2.15.1.3.7")] = v.Integer(5)
    rows[oid(base + "17.7.1.4.3.1.1.35")] = v.OctetString("demo")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=22161)
    parser.add_argument("--sparse", action="store_true")
    parser.add_argument("--core", action="store_true")
    parser.add_argument(
        "--fault-file", type=Path, help="When present simulate a link and PoE fault"
    )
    args = parser.parse_args()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", args.port))
    start = time.monotonic() - 500
    while True:
        raw, src = sock.recvfrom(65535)
        req, _ = decoder.decode(raw, asn1Spec=v.Message())
        if bytes(v.apiMessage.get_community(req)) != b"fixture":
            continue
        p = v.apiMessage.get_pdu(req)
        reply = v.apiMessage.get_response(req)
        response = v.apiMessage.get_pdu(reply)
        values = data(
            time.monotonic() - start,
            args.sparse,
            args.fault_file and args.fault_file.exists(),
            args.core,
        )
        cols = sorted(values)
        keys = [tuple(k) for k, _ in v.apiPDU.get_varbinds(p)]
        result = []
        if p.isSameTypeWith(v.GetRequestPDU()):
            result = [(k, values.get(k, v.NoSuchObject(""))) for k in keys]
        elif p.isSameTypeWith(v.GetNextRequestPDU()) or p.isSameTypeWith(v.GetBulkRequestPDU()):
            bulk = p.isSameTypeWith(v.GetBulkRequestPDU())
            reps = min(int(v.apiBulkPDU.get_max_repetitions(p)), 32) if bulk else 1
            single = int(v.apiBulkPDU.get_non_repeaters(p)) if bulk else 0
            for n in range(reps):
                for i, key in enumerate(keys):
                    if n and i < single:
                        continue
                    j = bisect.bisect_right(cols, key)
                    if j == len(cols):
                        result.append((key, v.EndOfMibView("")))
                    else:
                        keys[i] = cols[j]
                        result.append((cols[j], values[cols[j]]))
        else:
            continue
        v.apiPDU.set_varbinds(response, result)
        sock.sendto(encoder.encode(reply), src)


if __name__ == "__main__":
    main()
