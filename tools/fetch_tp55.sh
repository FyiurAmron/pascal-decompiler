#!/usr/bin/env bash
# TP 5.5 command-line compiler + RTL from a public GitHub repo of old DOS files.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
git clone --depth 1 https://github.com/apsteinmetz/turboPascal.git "$tmp/tp55"
mkdir -p "$here/tp55"
cp "$tmp/tp55/TPC.EXE" "$tmp/tp55/TURBO.TPL" "$here/tp55/"
ls -la "$here/tp55"
