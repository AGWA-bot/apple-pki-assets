#!/usr/bin/env python3
"""List the members of a remote zip (an IPSW) using HTTP range requests.

Prints one line per member: name, size, compression method, data offset
(tab separated), so that stored members can be fetched with a single ranged
download. Also saves BuildManifest.plist next to the listing if present.

usage: zipmembers.py URL OUTDIR
"""
import io
import os
import struct
import sys
import urllib.request
import zipfile


class RemoteFile(io.RawIOBase):
    def __init__(self, url):
        self.url = url
        self.pos = 0
        head = urllib.request.urlopen(urllib.request.Request(url, method="HEAD"))
        self.size = int(head.headers["Content-Length"])

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        self.pos = (offset, self.pos + offset, self.size + offset)[whence]
        return self.pos

    def readinto(self, buf):
        n = min(len(buf), self.size - self.pos)
        if n <= 0:
            return 0
        req = urllib.request.Request(
            self.url, headers={"Range": "bytes=%d-%d" % (self.pos, self.pos + n - 1)}
        )
        data = urllib.request.urlopen(req).read()
        buf[: len(data)] = data
        self.pos += len(data)
        return len(data)


def main():
    url, outdir = sys.argv[1], sys.argv[2]
    os.makedirs(outdir, exist_ok=True)
    raw = RemoteFile(url)
    z = zipfile.ZipFile(io.BufferedReader(raw, buffer_size=1 << 20))
    with open(os.path.join(outdir, "members.tsv"), "w") as listing:
        for info in z.infolist():
            # The local header repeats the name and has its own extra field.
            raw.seek(info.header_offset)
            header = bytearray(30)
            raw.readinto(header)
            if header[:4] != b"PK\x03\x04":
                raise SystemExit("bad local header for " + info.filename)
            name_len, extra_len = struct.unpack("<HH", header[26:30])
            offset = info.header_offset + 30 + name_len + extra_len
            listing.write(
                "%s\t%d\t%d\t%d\n"
                % (info.filename, info.compress_size, info.compress_type, offset)
            )
    if "BuildManifest.plist" in z.namelist():
        with open(os.path.join(outdir, "BuildManifest.plist"), "wb") as f:
            f.write(z.read("BuildManifest.plist"))


if __name__ == "__main__":
    main()
