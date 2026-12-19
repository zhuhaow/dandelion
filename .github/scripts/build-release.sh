#!/usr/bin/env bash
set -euo pipefail

[[ ${GITHUB_SHA:-} =~ ^[0-9a-fA-F]{8,}$ ]] || { echo "Expected a commit hash in GITHUB_SHA" >&2; exit 1; }

target=$1
package=$2
ext=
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
        ext=.exe
        ;;
esac

# Both packages inherit the workspace version.
pkg=$(cargo pkgid --locked -p dandelion)
pkg=${pkg%$'\r'}
export DANDELION_VERSION="${pkg##*[@#]}-edge.${GITHUB_SHA:0:8}"
export DANDELION_GATEWAY_VERSION="$DANDELION_VERSION"
cargo build --release --locked --target "$target" -p dandelion -p dandelion-gateway

mkdir -p dist
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

package_binary() (
    name=$1
    example=$2
    binary="$name$ext"
    output="$PWD/dist/$name-$package"
    mkdir -p "$stage/$name/check"
    cp "target/$target/release/$binary" LICENCE "$stage/$name/"
    cp "$3" "$stage/$name/$example"
    files=("$binary" "$example" LICENCE)
    if [[ $name == dandelion && $ext == .exe ]]; then
        case "$target" in
            x86_64-*) arch=amd64 ;;
            aarch64-*) arch=arm64 ;;
            *) echo "Unsupported Wintun target $target" >&2; exit 1 ;;
        esac
        python .github/scripts/install-wintun.py "$arch" "$stage/$name"
        files+=(wintun.dll WINTUN-LICENSE.txt)
    fi
    cd "$stage/$name"
    # Docker extracts these files as root and runs the binary as nonroot.
    chmod 755 "$binary"
    chmod 644 "$example" LICENCE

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

    if [[ $package == *.zip ]]; then
        python -m zipfile -c "$output" "${files[@]}"
        python -m zipfile -e "$output" check
    else
        COPYFILE_DISABLE=1 tar -czf "$output" "${files[@]}"
        tar -xzf "$output" -C check
    fi

    # Smoke-test the files extracted from the actual download.
    cd check
    for file in "${files[@]}"; do test -s "$file"; done
    version=$("./$binary" --version)
    echo "$version"
    [[ ${version%$'\r'} == "$name $DANDELION_VERSION" ]]
    if [[ $name == dandelion-gateway ]]; then
        sed 's/^alice = ""/alice = "test-token"/' "$example" > gateway.toml
        "./$binary" --check -c gateway.toml
    else
        "./$binary" --check -c "$example"
    fi
)

package_binary dandelion config.example.mjs crates/js/examples/config.mjs
package_binary dandelion-gateway gateway.example.toml apps/gateway/gateway.example.toml
