#!/usr/bin/env bash
# Install build dependencies. Keep compiler images and emu2 in this checkout.
set -euo pipefail
usage="Usage: tools/setup_ubuntu.sh [--verify]"
verify=false
case "${1-}" in
    --help) echo "$usage"; exit 0 ;;
    --verify) verify=true; shift ;;
esac
if (( $# || EUID == 0 )); then
    echo "$usage (run as a regular user with sudo access)" >&2
    exit 2
fi
cd "$(dirname "$0")/.."
packages=(build-essential ca-certificates git)
if ! command -v cargo >/dev/null || ! command -v rustc >/dev/null; then
    command -v rustup >/dev/null || packages+=(rustup)
elif rustc --version >/dev/null 2>&1 &&
     ! printf '1.85.0\n%s\n' "$(rustc --version | cut -d' ' -f2)" | sort -VC; then
    echo "Update the existing Rust toolchain to 1.85 or newer first." >&2
    exit 1
fi
if $verify; then
    packages+=(unzip dosbox-x xvfb xauth nasm)
fi
sudo apt-get update
sudo apt-get install --no-install-recommends "${packages[@]}"

if ! cargo --version >/dev/null 2>&1 || ! rustc --version >/dev/null 2>&1; then
    rustup toolchain install stable --profile minimal
fi
cargo fetch --locked
cargo metadata --frozen --format-version 1 >/dev/null

if $verify; then
    mkdir -p build/tmp
    export TMPDIR="$PWD/build/tmp"
    [[ -x tools/emu2/emu2 ]] || tools/fetch_emu2.sh
    tools/extract_bp.sh
    for version in 55 70 701; do
        dir=tools/tp$version
        if [[ ! -e $dir/TPC.EXE && ! -e $dir/TURBO.TPL ]]; then
            if [[ $version == 55 ]]; then
                tools/fetch_tp55.sh
            else
                "tools/extract_bpo$version.sh"
            fi
        elif [[ ! -s $dir/TPC.EXE || ! -s $dir/TURBO.TPL ]]; then
            echo "Incomplete compiler in $dir; check TPC.EXE and TURBO.TPL" >&2
            exit 1
        fi
    done
    sha256sum -c tools/tp50.sha256 tools/tp70.sha256 tools/tp701.sha256
fi
