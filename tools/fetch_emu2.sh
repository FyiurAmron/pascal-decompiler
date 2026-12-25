#!/usr/bin/env bash
# emu2, a small DOS emulator (GPL-2.0). tpdecomp runs it as a separate program.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
commit=9d8698d06e67359bc8b230c2d19d5b1503e60819
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
git init -q "$tmp/emu2"
git -C "$tmp/emu2" fetch -q --depth 1 https://github.com/dmsc/emu2.git "$commit"
git -C "$tmp/emu2" checkout -q FETCH_HEAD
make -C "$tmp/emu2" >/dev/null
mkdir -p "$here/emu2"
cp "$tmp/emu2/emu2" "$tmp/emu2/LICENSE" "$here/emu2/"
ls -la "$here/emu2"
