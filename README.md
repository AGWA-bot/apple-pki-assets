# apple-pki-assets

Apple's PKI trust assets (the root certificate trust store and related
files), collected from several places, mostly by GitHub Actions workflows.

## Trust store history (`security_certificates/`)

One directory per release of Apple's open source
[security_certificates](https://github.com/apple-oss-distributions/security_certificates)
project, from macOS 10.14 on, named after the project version. That version
identifies both the trust store and the snapshot of Apple's revocation
("valid") database it was released with. `latest.txt` names the directory with
the newest trust store.

    security_certificates/latest.txt
    security_certificates/<version>/VERSION.json
    security_certificates/<version>/<section>.pem

`VERSION.json` gives the trust store version, the valid database generation
and version, and the source tag and commit. Its `timestamp` is the author
date of that commit, which is when Apple produced the source;
`source.published` is when the commit was published to the repository, which
for older releases is years later.

| File | Contents |
|---|---|
| `system.pem` | Root CAs (`certificates/roots`) |
| `platform.pem` | Apple's own anchors, each limited to specific policies (macOS 26+) |
| `custom.pem` | Anchors trusted for a narrow purpose only (macOS 15.4+) |
| `test-system.pem`, `test-platform.pem`, `test-custom.pem` | Apple's test anchors (macOS 26+) |
| `blocked.pem` | Certificates whose keys Apple blocks (up to macOS 15) |
| `distrusted.pem` | Certificates Apple distrusts (up to macOS 12) |

**`blocked.pem` and `distrusted.pem` are not trust anchors**, and the other
files are not interchangeable: do not load every `.pem` here as a CA bundle.
`system.pem` itself contains roots with restrictions, described by the JSON
below.

Each certificate is preceded by one line of JSON:

    {"policy_oids":[],"ev_oids":["2.23.140.1.1"],"constraints":{"flags":513,"permitted_uses":[1,2]}}
    -----BEGIN CERTIFICATE-----
    ...

- `policy_oids`: Apple policy OIDs the anchor is limited to in this section.
  For a system root an empty list means no such limit.
- `ev_oids`: Extended Validation policy OIDs the root may issue under.
- `constraints`: the certificate's entry in the valid database snapshot, or
  `null` when it has none. `flags` is always present and is the database's raw
  bitmask for the CA. The other keys appear only when they apply and hold
  the data behind two of the flags: `issued_not_before`, `issued_not_after`
  (certificates must be issued inside this window) and `permitted_uses` (the
  database's policy identifiers, listed below). Everything else, such as
  known-intermediates-only or allowlist, is read from the flag bits.

  `permitted_uses` values, as defined in Apple's `SecRevocationDb.h`:

  | Value | Use |
  |---|---|
  | 0 | any |
  | 1 | TLS server authentication |
  | 2 | TLS client authentication |
  | 3 | email protection |
  | 4 | code signing |
  | 5 | time stamping |

  Flag bits, as defined in Apple's `SecRevocationDb.c`:

  | Bit | Name | Meaning |
  |---|---|---|
  | 0x001 | Complete | the database has all revocation info for this CA |
  | 0x002 | CheckOCSP | certificates from this CA must be checked by OCSP |
  | 0x004 | KnownOnly | any CA under this one must be in the database |
  | 0x008 | RequireCT | all certificates from this CA must have SCTs |
  | 0x010 | Allowlist | the entry lists valid certificates |
  | 0x020 | NoCACheck | no OCSP check needed to accept (deprecated) |
  | 0x040 | Overridable | the trust failure can be overridden |
  | 0x080 | DateConstraints | the CA has not-before or not-after limits |
  | 0x100 | NameConstraints | the CA has name constraints |
  | 0x200 | PolicyConstraints | the CA has policy (usage) limits |
  | 0x400 | NoCAv2Check | no OCSP check needed to accept |

Certificates are sorted by SHA-256 fingerprint. Limits that Apple places on
intermediate CAs are not represented, since only anchors are listed.

`update_security_certificates.py` builds the snapshots, and the
`update-security-certificates` workflow runs it daily to pick up new tags.

## Archived root stores (`archived/`)

The root stores Apple documents only as web pages, linked under "Archived
Root Stores" on <https://support.apple.com/en-us/103272>: iOS 7 to 11 and
OS X 10.9 (Mavericks) to macOS 10.13 (High Sierra).

    archived/<os>/trusted.pem       "Trusted certificates"
    archived/<os>/always_ask.pem    "Always Ask certificates"
    archived/<os>/blocked.pem       "Blocked certificates"

`<os>` is `ios-7` ... `ios-11` or `macos-10.9` ... `macos-10.13`. The files
are plain PEM, sorted by SHA-256 fingerprint. **Only `trusted.pem` holds
trust anchors.**

The pages do not contain the certificates themselves, so each listed entry
was looked up in a Certificate Transparency (CT) database and matched against
the details the page gives. All 2,268 entries on the ten pages were matched.

### What each page describes

Each page documents the last trust store of that OS line, not the one it
launched with. Seven pages state a trust store version:

| Directory | Page | Trust store version |
|---|---|---|
| `ios-7` | iOS 7.1.2 | 2014060300 |
| `ios-8` | iOS 8 | 2015051300 |
| `ios-9` | iOS 9 | 2015111600 |
| `ios-10` | iOS 10 | 2016102100 |
| `ios-11` | iOS 11 | 2018040200 |
| `macos-10.9` | OS X 10.9.4 Mavericks | not stated |
| `macos-10.10` | OS X 10.10 Yosemite | not stated (files identical to `ios-8`) |
| `macos-10.11` | OS X 10.11 El Capitan | not stated |
| `macos-10.12` | macOS Sierra | 2016102100 |
| `macos-10.13` | macOS High Sierra | 2018040200 |

The "Published Date" printed on the pages (2023 to 2025) is when the support
article was last edited, not the date of the store.

### Problems in the pages and how they were handled

**Six pages have no fingerprint.** Where a fingerprint is given (828 entries)
the certificate is looked up by it and the match is exact. Otherwise (1,440
entries) it is looked up by serial number and expiry date, and the candidates
are narrowed using what the page shows: signature algorithm, key size, key
type and, on the two text-format pages, the start date.

**Serial number and expiry are not unique.** Several CAs issued roots that
share both, for example the Thawte roots (serial 0 or 1, expiring at the end
of 2020), Comodo's AAA, Secure and Trusted Certificate Services, the Go Daddy
and Starfield G2 roots, and the two T-TeleSec GlobalRoots. For 73 entries the
candidates were told apart by name: the full subject on the text-format
pages, the certificate and issuer names on the table pages.

**One collision that the page cannot resolve.** "Certum Trusted Network CA"
(serial 0444C0) matches two certificates that agree in every field the table
pages show: the real root, and one with the same name, serial, dates, key
size and algorithm but an extra `OU=Development Certificate` and a different
key. On iOS 8 and 9 and OS X 10.10 and 10.11 the one chosen is the one that
the later pages list by fingerprint (`5C58468D...`). This assumes those four
releases trusted the same Certum root as their successors.

**A look-alike excluded by key size.** "TWCA Root Certification Authority"
(serial 01) also matches two certificates with the same subject, serial and
expiry. The pages list RSA 2048 with SHA-1, which only the real root
(`BFD88FE1...`) satisfies; the other is RSA 4096 with SHA-256. Matching on
serial and expiry alone would wrongly include it.

**Wrong details on the OS X 10.9 page.** At least two entries there (the EBG
and NetLock Arany roots) show the extensions of a different certificate; the
NetLock entry carries Network Solutions' key identifier and CRL address. The
serial, dates and subject are right. The subject key identifier on the page
is therefore used only to choose between otherwise equal candidates, never to
reject one.

**A duplicated entry.** The iOS 7 and OS X 10.9 pages list the blocked
"DigiNotar Cyber CA" (serial 07270FF9) twice with identical details. It is one
certificate, so those two `blocked.pem` files have 15 certificates for 16
listed entries.

**Certificates that do not parse.** A few blocked certificates, including
`*.google.com`, are rejected by a strict X.509 parser. They are included
as-is; where one is listed without a fingerprint it was matched through a
later page that lists the same serial and expiry with one.

## From Pallas (`pallas/`)

The `download-pallas-assets` workflow asks Pallas, Apple's over-the-air asset
server, for the `PKITrustStore` and `PKITrustSupplementals` assets, downloads
and unpacks them, and commits the result:

    pallas/<asset type>/assets.json     the server's listing (nonces removed)
    pallas/<asset type>/<id>.aar|.zip   the archive as served
    pallas/<asset type>/<id>/           its contents
    .../<name>.dmg.contents/            contents of a disk image in the asset

    .../certsTable.data.certs/          the root certificates, one .cer each

The trust store asset wraps its files (anchors, version and policy plists) in
an APFS disk image, so the workflow runs on macOS and copies them out. The
root certificates in it are packed into a single `certsTable.data`;
`splitcerts.py` writes them out individually, named by SHA-256 fingerprint.

The downloader is the Go program in `macospki/`. It pins Apple's root
certificates, verifies the signature on Pallas's response and the digest of
each download, and decrypts and unpacks the archives.

    go build -C macospki -o macospki-bin . && ./macospki-bin -o pallas

## From firmware images (`assets/`)

The `extract-pki-assets` workflow downloads the disk images from an IPSW on
Apple's CDN, decrypts and mounts them on a macOS runner, and commits what it
finds under `assets/<version>_<build>/<disk image>/`. Each directory has a
`versions.txt` listing the trust store versions it contains.
