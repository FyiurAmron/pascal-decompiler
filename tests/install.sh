#!/usr/bin/env bash
# Check the published layout without relying on the checkout at runtime.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/tmp
work=$(mktemp -d "$PWD/build/tmp/install.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
prefix="$work/local prefix"
tools/install.sh --prefix "$prefix"
cp corpus/BOMBKI/BOMBKI.EXE "$work/"
cd "$work"
unset TP50_DIR TP55_DIR TP70_DIR TP701_DIR EMU2_DIR TPDECOMP_EMU TPDECOMP_STATIC_DIR
export XDG_STATE_HOME="$work/state"
cli="$prefix/bin/tpdecomp"
printf 'invalid config\n' > tpdecomp.ini
"$cli" BOMBKI.EXE -vn -p offline
grep -q 'until KeyPressed;' offline/BOMBKI.PAS
test ! -e offline/byte-perfect.txt
test ! -d "$prefix/build"
printf 'invalid config\n' > "$prefix/share/tpdecomp/tpdecomp.ini"
if "$cli" --detect BOMBKI.EXE; then
    echo "Installed config was ignored" >&2
    exit 1
fi
