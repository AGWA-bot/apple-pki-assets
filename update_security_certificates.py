#!/usr/bin/env python3
"""Build PEM trust store snapshots from Apple's security_certificates sources.

For every tag of the security_certificates repository that is not yet present,
this writes a directory

    security_certificates/<version>/
        VERSION.json        timestamp, trust store version, valid database
                            version, source
        system.pem          certificates/roots
        platform.pem        certificates/platform
        custom.pem          certificates/custom
        test-system.pem     certificates/test-roots
        test-platform.pem   certificates/test-platform
        test-custom.pem     certificates/test-custom
        blocked.pem         certificates/revoked
        distrusted.pem      certificates/distrusted

(a file is only written when the tag has that directory) and then rewrites
security_certificates/latest.txt.

In the PEM files every certificate is preceded by one line holding a JSON
object:

    policy_oids   policies the anchor is limited to in this section
                  (certificates/constraints.json)
    ev_oids       Extended Validation policies the root may issue under
                  (certificates/EVRoots.json or evroot.config; system only)
    constraints   the certificate's entry in the valid database snapshot of
                  the same tag, or null when it has none

blocked.pem and distrusted.pem list certificates Apple refuses. They are NOT
trust anchors.
"""

import argparse
import base64
import datetime
import hashlib
import json
import os
import plistlib
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile

REPOSITORY = "https://github.com/apple-oss-distributions/security_certificates"
TAG_PREFIX = "security_certificates-"
FIRST_VERSION = "55093.200.19"  # macOS 10.14
FORMAT = 1

# Output file -> (directory under certificates/, key in constraints.json).
SECTIONS = {
    "system": ("roots", "system"),
    "platform": ("platform", "platform"),
    "custom": ("custom", "custom"),
    "test-system": ("test-roots", "test-system"),
    "test-platform": ("test-platform", "test-platform"),
    "test-custom": ("test-custom", "test-custom"),
    "blocked": ("revoked", None),
    "distrusted": ("distrusted", None),
}
# Sections whose certificates are not trusted get no trust metadata.
UNTRUSTED_SECTIONS = {"blocked", "distrusted"}
EV_SECTIONS = {"system", "test-system"}

# Flags of a group in the valid database (SecRevocationDb.c).
VALID_KNOWN_ONLY = 1 << 2
VALID_REQUIRE_CT = 1 << 3
VALID_ALLOWLIST = 1 << 4
VALID_DATE_CONSTRAINTS = 1 << 7
VALID_NAME_CONSTRAINTS = 1 << 8
VALID_POLICY_CONSTRAINTS = 1 << 9

# Policy identifiers in a group's policy constraints (SecRevocationDb.h).
VALID_POLICIES = {
    0: "any",
    1: "server_auth",
    2: "client_auth",
    3: "email",
    4: "code_signing",
    5: "time_stamping",
}

# The valid database stores dates as seconds since 2001-01-01 and uses these
# values for "no limit".
CF_EPOCH = datetime.datetime(2001, 1, 1, tzinfo=datetime.timezone.utc)
NO_NOT_BEFORE = -3155760000.0  # 1901-01-01
NO_NOT_AFTER = 31556908800.0  # 3001-01-01


def warn(message):
    print("warning: " + message, file=sys.stderr)


def version_key(version):
    return tuple(int(part) for part in version.split("."))


def oid_key(oid):
    return tuple(int(part) for part in oid.split("."))


def git(*args, cwd=None):
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, stdout=subprocess.PIPE
    ).stdout.decode()


def remote_tags(repository):
    """Returns {version: tag name} for the repository's release tags."""
    tags = {}
    for line in git("ls-remote", "--tags", "--refs", repository).splitlines():
        ref = line.split("\t")[1]
        name = ref[len("refs/tags/"):]
        match = re.fullmatch(re.escape(TAG_PREFIX) + r"(\d+(?:\.\d+)*)", name)
        if match:
            tags[match.group(1)] = name
    return tags


def checkout_tag(repository, tag, dest):
    """Extracts the tree of one tag into dest.

    Returns the commit id, the commit's author date (when Apple produced the
    source) and its committer date (when it was published to the repository).
    """
    with tempfile.TemporaryDirectory() as gitdir:
        git("init", "-q", "--bare", gitdir)
        git("fetch", "-q", "--depth", "1", repository,
            "refs/tags/%s:refs/tags/%s" % (tag, tag), cwd=gitdir)
        commit = git("rev-list", "-n", "1", tag, cwd=gitdir).strip()
        authored, published = git(
            "show", "-s", "--format=%at %ct", commit, cwd=gitdir).split()
        archive = os.path.join(gitdir, "tree.tar")
        git("archive", "-o", archive, tag, cwd=gitdir)
        subprocess.run(["tar", "-xf", archive, "-C", dest], check=True)
    return commit, utc_timestamp(int(authored)), utc_timestamp(int(published))


def utc_timestamp(seconds):
    when = datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc)
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def read_certificate(path):
    """Returns the DER encoding of the certificate in a file, or None."""
    with open(path, "rb") as f:
        data = f.read()
    if b"-----BEGIN CERTIFICATE-----" in data:
        body = data.split(b"-----BEGIN CERTIFICATE-----", 1)[1]
        body = body.split(b"-----END CERTIFICATE-----", 1)[0]
        data = base64.b64decode(body)
    # A certificate is a DER SEQUENCE with a long-form length.
    if len(data) > 4 and data[0] == 0x30 and data[1] in (0x81, 0x82, 0x83):
        return data
    return None


def read_section(directory):
    """Returns ({sha256: DER}, {file name: sha256}) for a certificate directory."""
    certs, by_name = {}, {}
    for name in sorted(os.listdir(directory)):
        path = os.path.join(directory, name)
        if name.startswith(".") or not os.path.isfile(path):
            continue
        der = read_certificate(path)
        if der is None:
            warn("%s is not a certificate, skipping" % path)
            continue
        digest = hashlib.sha256(der).hexdigest().upper()
        certs[digest] = der
        by_name[name] = digest
    return certs, by_name


def read_ev_oids(certificates_dir, root_names):
    """Returns {sha256: [EV policy OIDs]}."""
    ev = {}
    json_path = os.path.join(certificates_dir, "EVRoots.json")
    config_path = os.path.join(certificates_dir, "evroot.config")
    if os.path.exists(json_path):
        with open(json_path) as f:
            for digest, oids in json.load(f)["EV_config"].items():
                ev.setdefault(digest.upper(), set()).update(oids)
    elif os.path.exists(config_path):
        # Each line is an OID followed by the quoted file names of the roots
        # that may issue under it.
        with open(config_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                fields = shlex.split(line, comments=True)
                if not fields:
                    continue
                oid, names = fields[0], fields[1:]
                if not re.fullmatch(r"\d+(\.\d+)+", oid):
                    warn("evroot.config: unexpected line %r" % line.strip())
                    continue
                for name in names:
                    digest = root_names.get(name)
                    if digest is None:
                        warn("evroot.config: %s lists unknown root %r" % (oid, name))
                        continue
                    ev.setdefault(digest, set()).add(oid)
    return {digest: sorted(oids, key=oid_key) for digest, oids in ev.items()}


class ValidDatabase:
    """The snapshot of Apple's revocation ("valid") database in a source tree."""

    def __init__(self, path):
        self.db = sqlite3.connect(path)
        columns = [row[1] for row in self.db.execute("PRAGMA table_info(groups)")]
        self.has_policies = "policies" in columns
        tables = [row[0] for row in self.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")]
        self.has_dates = "dates" in tables

    def admin(self, key):
        row = self.db.execute("SELECT ival FROM admin WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def constraints(self, digest):
        """Returns the database's entry for a CA certificate, or None.

        The certificate is identified by its SHA-256 digest. The result always
        has the raw "flags" bitmask; the other keys spell out the flags that
        restrict the CA.
        """
        row = self.db.execute(
            "SELECT groupid FROM issuers WHERE issuer_hash=?",
            (bytes.fromhex(digest),)).fetchone()
        if row is None:
            return None
        groupid = row[0]
        flags = self.db.execute(
            "SELECT flags FROM groups WHERE groupid=?", (groupid,)).fetchone()[0] or 0

        out = {"flags": flags}
        if flags & VALID_DATE_CONSTRAINTS and self.has_dates:
            dates = self.db.execute(
                "SELECT notbefore, notafter FROM dates WHERE groupid=?",
                (groupid,)).fetchone()
            if dates:
                not_before, not_after = dates
                if not_before is not None and not_before > NO_NOT_BEFORE:
                    out["issued_not_before"] = self._date(not_before)
                if not_after is not None and not_after < NO_NOT_AFTER:
                    out["issued_not_after"] = self._date(not_after)
        if flags & VALID_POLICY_CONSTRAINTS and self.has_policies:
            blob = self.db.execute(
                "SELECT policies FROM groups WHERE groupid=?", (groupid,)).fetchone()[0]
            if blob:
                # A count followed by that many policy identifiers.
                out["permitted_uses"] = [VALID_POLICIES[p] for p in blob[1:1 + blob[0]]]
        if flags & VALID_KNOWN_ONLY:
            out["known_intermediates_only"] = True
        if flags & VALID_REQUIRE_CT:
            out["require_ct"] = True
        if flags & VALID_ALLOWLIST:
            out["allowlist"] = True
        if flags & VALID_NAME_CONSTRAINTS:
            # Only the flag is reported: no snapshot has used it so far, and
            # Apple's published code does not store the constraints themselves.
            out["name_constraints"] = True
        return out

    @staticmethod
    def _date(seconds):
        when = CF_EPOCH + datetime.timedelta(seconds=seconds)
        return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def read_plist(tree, *candidates):
    for candidate in candidates:
        path = os.path.join(tree, candidate)
        if os.path.exists(path):
            with open(path, "rb") as f:
                return plistlib.load(f)
    return None


def pem(der):
    body = base64.b64encode(der).decode()
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n" % "\n".join(lines)


def build(tree, version, tag, source, repository, out_dir):
    """Writes the snapshot directory for one extracted source tree."""
    commit, authored, published = source
    certificates_dir = os.path.join(tree, "certificates")

    asset_version = read_plist(tree, "config/AssetVersion.plist",
                               "certificates/AssetVersion.plist", "AssetVersion.plist")
    if not asset_version or "VersionNumber" not in asset_version:
        raise SystemExit("%s: no trust store version found" % tag)
    trust_store_version = int(asset_version["VersionNumber"])

    valid = None
    valid_path = os.path.join(tree, "valid_db_snapshot", "valid.sqlite3")
    if os.path.exists(valid_path):
        valid = ValidDatabase(valid_path)
    else:
        warn("%s: no valid database snapshot" % tag)
    valid_update = read_plist(tree, "valid_db_snapshot/ValidUpdate.plist") or {}
    valid_version = valid_update.get("Version")
    valid_generation = valid_update.get("Generation")
    if valid is not None:
        if valid_version is None:
            valid_version = valid.admin("version")
        if valid_generation is None:
            valid_generation = valid.admin("generation")

    # constraints.json maps section -> certificate -> policy OIDs. Before
    # macOS 26 it had no sections and mapped certificates directly; those
    # entries apply to the certificate in whichever section it is found.
    constraints_path = os.path.join(certificates_dir, "constraints.json")
    policy_constraints = {}
    flat_constraints = {}
    if os.path.exists(constraints_path):
        with open(constraints_path) as f:
            text = f.read()
        try:
            loaded = json.loads(text)
        except json.JSONDecodeError:
            # One release shipped the file with a trailing comma.
            loaded = json.loads(re.sub(r",(\s*[}\]])", r"\1", text))
        if all(isinstance(value, list) for value in loaded.values()):
            flat_constraints = {digest.upper(): oids for digest, oids in loaded.items()}
        else:
            policy_constraints = loaded
    known_keys = {key for _, key in SECTIONS.values() if key}
    for key in policy_constraints:
        if key not in known_keys:
            raise SystemExit("%s: constraints.json has unknown section %r" % (tag, key))

    sections = {}
    names = {}
    for section, (directory, _) in SECTIONS.items():
        path = os.path.join(certificates_dir, directory)
        if os.path.isdir(path):
            certs, by_name = read_section(path)
            if certs:
                sections[section] = certs
                names[section] = by_name
    if "system" not in sections:
        raise SystemExit("%s: no root certificates found" % tag)

    for digest in flat_constraints:
        if not any(digest in certs for section, certs in sections.items()
                   if section not in UNTRUSTED_SECTIONS):
            warn("%s: constraints.json lists %s, which is not an anchor" % (tag, digest))

    ev_oids = read_ev_oids(certificates_dir, names["system"])
    ev_sections = set()
    for section in EV_SECTIONS & sections.keys():
        ev_sections.update(sections[section])
    for digest in ev_oids:
        if digest not in ev_sections:
            warn("%s: EV entry for %s, which is not a system root" % (tag, digest))

    tmp_dir = out_dir + ".tmp"
    shutil.rmtree(tmp_dir, ignore_errors=True)
    os.makedirs(tmp_dir)

    for section, certs in sections.items():
        key = SECTIONS[section][1]
        section_policies = {
            digest.upper(): oids for digest, oids in policy_constraints.get(key, {}).items()
        } if key else {}
        for digest in section_policies:
            if digest not in certs:
                warn("%s: constraints.json %s lists %s, which is not in that section"
                     % (tag, key, digest))

        records = []
        for digest in sorted(certs):
            record = {"policy_oids": [], "ev_oids": [], "constraints": None}
            if section not in UNTRUSTED_SECTIONS:
                oids = section_policies.get(digest, flat_constraints.get(digest, []))
                record["policy_oids"] = sorted(oids, key=oid_key)
                if section in EV_SECTIONS:
                    record["ev_oids"] = ev_oids.get(digest, [])
                if valid is not None:
                    record["constraints"] = valid.constraints(digest)
            records.append(json.dumps(record, separators=(",", ":")) + "\n" + pem(certs[digest]))
        with open(os.path.join(tmp_dir, section + ".pem"), "w") as f:
            f.write("\n".join(records))

    version_info = {
        "format": FORMAT,
        "security_certificates": version,
        "timestamp": authored,
        "trust_store_version": trust_store_version,
        "valid_db": {"generation": valid_generation, "version": valid_version},
        "source": {
            "repository": repository,
            "tag": tag,
            "commit": commit,
            "published": published,
        },
    }
    with open(os.path.join(tmp_dir, "VERSION.json"), "w") as f:
        json.dump(version_info, f, indent=2)
        f.write("\n")

    shutil.rmtree(out_dir, ignore_errors=True)
    os.rename(tmp_dir, out_dir)
    return {section: len(certs) for section, certs in sections.items()}


def write_latest(out_root):
    """Points latest.txt at the snapshot with the newest trust store.

    Snapshots that share a trust store version are ordered by their
    security_certificates version.
    """
    best = None
    for name in os.listdir(out_root):
        path = os.path.join(out_root, name, "VERSION.json")
        if not os.path.exists(path):
            continue
        with open(path) as f:
            info = json.load(f)
        key = (info["trust_store_version"], version_key(name))
        if best is None or key > best[0]:
            best = (key, name)
    if best is None:
        return None
    with open(os.path.join(out_root, "latest.txt"), "w") as f:
        f.write(best[1] + "\n")
    return best[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--repository", default=REPOSITORY)
    parser.add_argument("--out", default="security_certificates",
                        help="output directory (default: %(default)s)")
    parser.add_argument("--first", default=FIRST_VERSION,
                        help="oldest version to include (default: %(default)s, macOS 10.14)")
    parser.add_argument("--rebuild", action="store_true",
                        help="rebuild snapshots that already exist")
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)
    tags = remote_tags(args.repository)
    wanted = sorted(
        (v for v in tags if version_key(v) >= version_key(args.first)), key=version_key)

    added = []
    for version in wanted:
        out_dir = os.path.join(args.out, version)
        if os.path.exists(os.path.join(out_dir, "VERSION.json")) and not args.rebuild:
            continue
        with tempfile.TemporaryDirectory() as tree:
            source = checkout_tag(args.repository, tags[version], tree)
            counts = build(tree, version, tags[version], source, args.repository, out_dir)
        added.append(version)
        print("%s: %s" % (version, ", ".join("%s=%d" % item for item in counts.items())))

    latest = write_latest(args.out)
    print("added %d snapshot(s); latest is %s" % (len(added), latest))


if __name__ == "__main__":
    main()
