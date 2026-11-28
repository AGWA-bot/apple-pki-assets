# apple-pki-assets

Apple's PKI trust assets (the root certificate trust store and related
files), collected from two places by GitHub Actions workflows.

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
