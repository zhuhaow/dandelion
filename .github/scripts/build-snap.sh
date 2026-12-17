#!/usr/bin/env bash
set -euo pipefail
umask 022

[[ ${GITHUB_SHA:-} =~ ^[0-9a-fA-F]{8,}$ ]] || { echo "Expected a commit hash in GITHUB_SHA" >&2; exit 1; }

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

for arch in amd64 arm64; do
    root="$stage/$arch"
    mkdir -p "$root/meta/hooks"
    tar -xzf "dist/dandelion-gateway-linux-$arch-musl.tar.gz" -C "$root"
    install -m 755 apps/gateway/snap/hooks/install "$root/meta/hooks/install"
    sed -e "s/@ARCH@/$arch/" -e "s/@COMMIT@/${GITHUB_SHA:0:8}/" \
        apps/gateway/snap/snap.yaml > "$root/meta/snap.yaml"
    snap pack "$root" dist --filename="dandelion-gateway_$arch.snap"
done
