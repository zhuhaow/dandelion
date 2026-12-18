#!/usr/bin/env bash
set -euo pipefail
umask 022

[[ ${GITHUB_SHA:-} =~ ^[0-9a-fA-F]{8,}$ ]] || { echo "Expected a commit hash in GITHUB_SHA" >&2; exit 1; }

app=${1:-gateway}
case "$app" in
    gateway) name=dandelion-gateway ;;
    client) name=dandelion ;;
    *) echo "Expected client or gateway" >&2; exit 1 ;;
esac

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

for arch in amd64 arm64; do
    root="$stage/$arch"
    mkdir -p "$root/meta/hooks"
    tar -xzf "dist/$name-linux-$arch-musl.tar.gz" -C "$root"
    install -m 755 "apps/$app/snap/hooks/install" "$root/meta/hooks/install"
    sed -e "s/@ARCH@/$arch/" -e "s/@COMMIT@/${GITHUB_SHA:0:8}/" \
        "apps/$app/snap/snap.yaml" > "$root/meta/snap.yaml"
    snap pack "$root" dist --filename="${name}_$arch.snap"
done
