# apple-pki-assets

PKI trust assets (the root certificate trust store and related files) taken
from Apple firmware images.

The `extract-pki-assets` workflow downloads the disk images from an IPSW on
Apple's CDN, decrypts and mounts them on a macOS runner, and commits what it
finds under `assets/<version>_<build>/<disk image>/`. Each directory has a
`versions.txt` listing the trust store versions it contains.
