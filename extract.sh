#!/bin/bash
# Pull the PKI trust assets out of an Apple firmware image (IPSW).
#
# Only the disk images inside the IPSW are downloaded, one at a time. Each is
# decrypted if needed, mounted read-only, searched, and deleted again.
#
# usage: extract.sh IPSW_URL
set -euo pipefail

URL=$1
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${RUNNER_TEMP:-/tmp}/pki-work
MNT=$WORK/mnt
MAX_COPY_KB=$((200 * 1024))

rm -rf "$WORK"
mkdir -p "$WORK"

python3 "$HERE/zipmembers.py" "$URL" "$WORK"
echo "IPSW members:"
sort -t$'\t' -k2 -n -r "$WORK/members.tsv" | head -12

version=$(plutil -extract ProductVersion raw "$WORK/BuildManifest.plist")
build=$(plutil -extract ProductBuildVersion raw "$WORK/BuildManifest.plist")
ipsw_name=$(basename "$URL")
OUT=$HERE/assets/${version}_${build}
echo "Firmware: $ipsw_name ($version, $build) -> $OUT"
rm -rf "$OUT"
mkdir -p "$OUT"

# Copies one file or directory from the mounted image into the output tree,
# keeping its path.
collect() {
    local image=$1 path=$2
    local rel=${path#"$MNT"/}
    local kb
    kb=$(sudo du -sk "$path" 2>/dev/null | cut -f1)
    if [ "${kb:-0}" -gt "$MAX_COPY_KB" ]; then
        echo "  skipping $rel (${kb} KB)"
        return
    fi
    echo "  $rel (${kb} KB)"
    mkdir -p "$OUT/$image/$(dirname "$rel")"
    sudo cp -R "$path" "$OUT/$image/$(dirname "$rel")/"
}

while IFS=$'\t' read -r name size method offset <&3; do
    case "$name" in
        *.dmg | *.dmg.aea) ;;
        *) continue ;;
    esac
    [ "$size" -ge 5000000 ] || continue
    if [ "$method" != 0 ]; then
        echo "== $name: compressed in the zip, skipping"
        continue
    fi

    echo "== $name ($((size / 1048576)) MiB)"
    file=$WORK/$(basename "$name")
    curl -fsS --retry 3 -r "$offset-$((offset + size - 1))" -o "$file" "$URL"

    image=$(basename "$name")
    image=${image%.aea}
    dmg=$file
    if [[ "$name" == *.aea ]]; then
        mkdir -p "$WORK/dec"
        if ! ipsw fw aea "$file" --output "$WORK/dec" </dev/null; then
            echo "  could not decrypt, skipping"
            rm -rf "$file" "$WORK/dec"
            continue
        fi
        rm -f "$file"
        dmg=$(find "$WORK/dec" -type f | head -1)
    fi

    mkdir -p "$MNT"
    if hdiutil attach -nobrowse -readonly -mountpoint "$MNT" "$dmg" </dev/null >/dev/null 2>&1; then
        sysver=$MNT/System/Library/CoreServices/SystemVersion.plist
        [ -f "$sysver" ] && plutil -p "$sysver" | sed 's/^/  /'

        found=0
        bundle=$MNT/System/Library/Security/Certificates.bundle
        if [ -d "$bundle" ]; then
            collect "$image" "$bundle"
            found=1
        fi
        # Anything else named after the PKI trust assets (preinstalled
        # MobileAsset copies, for example).
        while IFS= read -r path; do
            collect "$image" "$path"
            found=1
        done < <(sudo find "$MNT" -iname '*PKITrust*' -prune -print 2>/dev/null </dev/null || true)
        [ "$found" = 1 ] || echo "  no PKI assets in this image"

        hdiutil detach "$MNT" -force </dev/null >/dev/null 2>&1 || true
    else
        echo "  not a mountable disk image, skipping"
    fi
    rm -rf "$file" "$WORK/dec"
done 3<"$WORK/members.tsv"

sudo chown -R "$(id -u):$(id -g)" "$OUT"
chmod -R u+rwX "$OUT"

# A readable summary: every trust store version file that was found.
{
    echo "Source: $ipsw_name"
    echo "Version: $version ($build)"
    echo
    find "$OUT" -name AssetVersion.plist | sort | while IFS= read -r f; do
        echo "${f#"$OUT"/}"
        plutil -p "$f" | sed 's/^/    /'
    done
} >"$OUT/versions.txt"

echo
cat "$OUT/versions.txt"
