#!/usr/bin/env bash
# Only publishing to a system prefix needs elevated privileges.
set -euo pipefail
usage="Usage: tools/install.sh [--prefix /absolute/path] [--system]"
prefix=
publish=()
while (( $# )); do
    case $1 in
        --prefix) prefix=${2:?missing prefix}; shift 2 ;;
        --system) publish=(sudo); shift ;;
        --help) echo "$usage"; exit 0 ;;
        *) echo "$usage" >&2; exit 2 ;;
    esac
done
if (( EUID == 0 )) || [[ -z $prefix && ${#publish[@]} != 0 ]]; then
    echo "$usage (run as a regular user; --system requires --prefix)" >&2
    exit 2
fi
prefix=${prefix:-"$HOME/.local"}
[[ $prefix == /* ]] || { echo "$usage" >&2; exit 2; }
cd "$(dirname "$0")/.."
bin=$prefix/bin/tpdecomp
config=$prefix/share/tpdecomp/tpdecomp.ini
if [[ -L $bin || -L $config || ( -e $bin && ! -f $config ) ]]; then
    echo "Refusing to overwrite an unrelated command or symbolic link" >&2
    exit 1
fi
cargo build --locked --release --no-default-features --bin tpdecomp --target-dir build/target
"${publish[@]}" install -Dm644 tpdecomp.ini "$config"
"${publish[@]}" install -Dm755 build/target/release/tpdecomp "$bin"
"$bin" --detect corpus/BOMBKI/BOMBKI.EXE
echo "Installed $bin"
