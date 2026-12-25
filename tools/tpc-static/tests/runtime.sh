#!/usr/bin/env bash
# Linux x86-64. Set SANITIZE=1 for AddressSanitizer and UBSan.
set -euo pipefail
cd "$(dirname "$0")/../../.."
mkdir -p build/tmp
tmp=$(mktemp -d build/tmp/static-runtime.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
export TMPDIR="$PWD/$tmp"
flags=(-std=gnu11 -O2 -Wall -Wextra -Werror -mno-red-zone)
if [[ ${SANITIZE:-0} == 1 ]]; then
    flags+=(-g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
fi
runtime=tools/tpc-static/runtime
"${CC:-cc}" "${flags[@]}" -iquote "$runtime" tools/tpc-static/tests/runtime.c \
    "$runtime"/{system,dos}.c -Wl,--wrap=clock_gettime -o "$tmp/test"
TZ=UTC0 "$tmp/test"
