#!/usr/bin/env bash
# Extract the TP 7.01 DOS toolchain (TPC.EXE, TURBO.TPL)
# from the vendored Borland Pascal with Objects 7.01 floppy
# archive into tools/tp701, then verify every extracted file
# against tools/tp701.sha256.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$here/tp701"
unzip -o -q "$here/bpo701.all/Disk10/TPC.ZIP" -d "$here/tp701"
unzip -o -q "$here/bpo701.all/Disk8/RTPL.ZIP" -d "$here/tp701"
(cd "$here/.." && sha256sum -c tools/tp701.sha256)
ls -la "$here/tp701"
