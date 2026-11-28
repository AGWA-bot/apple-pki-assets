#!/usr/bin/env python3
"""Split a trust store certsTable.data into one DER file per certificate.

certsTable.data is a sequence of records: a 32 bit record length, a 32 bit
certificate length, the DER certificate, then padding up to the record length
(integers are little endian). Certificates are written to
<certsTable.data>.certs/<SHA-256 fingerprint>.cer, the naming Apple uses for
the Anchors directory of the trust store shipped in the OS.

usage: splitcerts.py CERTSTABLE...
"""
import hashlib
import os
import shutil
import struct
import sys


def split(path):
    with open(path, "rb") as f:
        table = f.read()
    outdir = path + ".certs"
    shutil.rmtree(outdir, ignore_errors=True)
    os.makedirs(outdir)

    offset = count = 0
    while offset < len(table):
        if offset + 8 > len(table):
            raise SystemExit("%s: truncated record header at %d" % (path, offset))
        record_len, cert_len = struct.unpack_from("<II", table, offset)
        if record_len < 8 + cert_len or offset + record_len > len(table):
            raise SystemExit("%s: bad record at %d" % (path, offset))
        cert = table[offset + 8 : offset + 8 + cert_len]
        if cert[:1] != b"\x30":
            raise SystemExit("%s: record at %d is not a certificate" % (path, offset))
        name = hashlib.sha256(cert).hexdigest().upper() + ".cer"
        with open(os.path.join(outdir, name), "wb") as f:
            f.write(cert)
        count += 1
        offset += record_len
    print("%s: %d certificates -> %s" % (path, count, outdir))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    for arg in sys.argv[1:]:
        split(arg)
