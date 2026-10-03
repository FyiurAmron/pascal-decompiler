#!/usr/bin/env bash
# Extract the TP 7.0 DOS toolchain (TPC.EXE, TURBO.TPL)
# from the vendored Borland Pascal with Objects 7.0 floppy
# archive into tools/tp70, then verify every extracted file
# against tools/tp70.sha256.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
d="$here/bpo70.all/disk12"
mkdir -p "$here/tp70"
unzip -o -q "$d/TPC.ZIP" -d "$here/tp70"
unzip -o -q "$d/RTPL.ZIP" -d "$here/tp70"
(cd "$here/.." && sha256sum -c tools/tp70.sha256)
ls -la "$here/tp70"
