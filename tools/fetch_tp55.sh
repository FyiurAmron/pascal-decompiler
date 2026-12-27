#!/usr/bin/env bash
# TP 5.5 command-line compiler, RTL and Graph unit from a pinned GitHub revision.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
commit=331e8901b771ee0871aef9214f6ae2de4fc8d4a5
mkdir -p "$here/../build/tmp"
tmp="$(mktemp -d "$here/../build/tmp/tp55.XXXXXXXX")"
trap 'rm -rf "$tmp"' EXIT
git init -q "$tmp/tp55"
git -C "$tmp/tp55" fetch -q --depth 1 https://github.com/apsteinmetz/turboPascal.git "$commit"
git -C "$tmp/tp55" checkout -q FETCH_HEAD
mkdir -p "$here/tp55"
cp "$tmp/tp55/TPC.EXE" "$tmp/tp55/TURBO.TPL" "$tmp/tp55/EXE/GRAPH.TPU" "$here/tp55/"
ls -la "$here/tp55"
