#!/usr/bin/env bash
set -euo pipefail

target=$1
archive="dandelion-gateway-$2"
binary=dandelion-gateway
case "$target" in
    *-linux-musl)
        export "CC_${target//-/_}=musl-gcc"
        export "CARGO_TARGET_$(echo "$target" | tr 'a-z-' 'A-Z_')_LINKER=musl-gcc"
        export RUSTFLAGS="-C target-feature=+crt-static"
        ;;
    *-windows-msvc)
        # Git Bash may not inherit the runner's LLVM path (ring needs clang on ARM64).
        export PATH="$PATH:/c/Program Files/LLVM/bin"
        export RUSTFLAGS="-C target-feature=+crt-static"
        binary+=.exe
        ;;
esac

pkg=$(cargo pkgid --locked -p dandelion-gateway)
pkg=${pkg%$'\r'}
export DANDELION_GATEWAY_VERSION="${pkg##*[@#]}-edge.${GITHUB_SHA:0:8}"
cargo build --release --locked --target "$target" -p dandelion-gateway

mkdir -p dist
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp "target/$target/release/$binary" apps/gateway/gateway.example.toml LICENCE "$stage/"
output="$PWD/dist/$archive"
cd "$stage"

case "$target" in
    *-linux-musl)
        elf=$(readelf -l -d "$binary")
        if grep -Eq 'INTERP|NEEDED' <<< "$elf"; then
            echo "Unexpected dynamic dependency in $binary" >&2
            exit 1
        fi
        ;;
    *-windows-msvc)
        imports=$(llvm-readobj --coff-imports "$binary")
        if grep -Eiq 'Name: (vcruntime|msvcp[0-9]|ucrtbase|api-ms-win-crt-)' <<< "$imports"; then
            echo "Unexpected dynamic CRT in $binary" >&2
            exit 1
        fi
        ;;
esac

# Smoke-test the files extracted from the actual download.
mkdir check
if [[ $archive == *.zip ]]; then
    python -m zipfile -c "$output" "$binary" gateway.example.toml LICENCE
    python -m zipfile -e "$output" check
else
    COPYFILE_DISABLE=1 tar -czf "$output" "$binary" gateway.example.toml LICENCE
    tar -xzf "$output" -C check
fi
cd check
test -s LICENCE
version=$("./$binary" --version)
echo "$version"
[[ ${version%$'\r'} == "dandelion-gateway $DANDELION_GATEWAY_VERSION" ]]
sed 's/^alice = ""/alice = "test-token"/' gateway.example.toml > gateway.toml
"./$binary" --check -c gateway.toml
