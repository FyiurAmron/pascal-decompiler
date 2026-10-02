#!/usr/bin/env bash
# Fetch Turbo Pascal 7.0's command-line compiler + RTL from the public GitHub archive
# and unpack them into tools/tp70 (TPC.EXE, TURBO.TPL). TP 5.5 is not on GitHub: put
# TPC.EXE (+ TURBO.TPL) from Embarcadero's Antique Software / archive.org into tools/tp55
# or point TP55_DIR at it.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
git clone --depth 1 https://github.com/j2inet/BorelandTurboPascal.git "$tmp/tp7"
d="$tmp/tp7/7.0/floppy-disks/files/disk1"
mkdir -p "$here/tp70"
unzip -o -q "$d/TPC.ZIP" -d "$here/tp70"
unzip -o -q "$d/TPL.ZIP" -d "$here/tp70"
ls -la "$here/tp70"
