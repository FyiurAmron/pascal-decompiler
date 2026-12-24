#!/bin/sh
# Decompile one corpus input into a project under build/.
#
#   tests/de.sh NAME [OPTIONS...]    e.g. tests/de.sh BOMBKI/BOMBKI.EXE -v
#
# NAME is a file under corpus/; the project goes to build/NAME, which is
# replaced. OPTIONS go to the decompiler. DE selects it:
#   DE=rs      standalone Rust binary, built first if needed (default)
#   DE=py      de.py: Python, calling the built Rust extension where it can
#   DE=pyonly  de.py with TPDECOMP_RUST=0: pure Python
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
if [ $# -eq 0 ]; then
    sed -n '2,10s/^# \{0,1\}//p' "$0" >&2
    exit 2
fi
name=$1
shift
case $name in
    /* | ../* | */../* | *.. | '')
        echo "de.sh: NAME must be a path under corpus/: $name" >&2
        exit 2 ;;
esac
input=$root/corpus/$name
if [ ! -f "$input" ]; then
    echo "de.sh: no such file: corpus/$name" >&2
    exit 2
fi
output=$root/build/$name

case ${DE:-rs} in
    rs)
        # Cargo repeats the compiler warnings on every build; show them
        # only when the build fails.
        log=$root/build/tmp/de-build.log
        binary=$root/build/target/release/tpdecomp
        mkdir -p "$root/build/tmp"
        # A rebuild takes a minute or two and prints nothing, so say so.
        if [ ! -x "$binary" ] || [ -n "$(cd "$root" && find tpdecomp/src Cargo.toml Cargo.lock -newer "$binary" -print -quit)" ]; then
            echo "de.sh: building tpdecomp (a minute or two)..." >&2
        fi
        if ! (cd "$root" && cargo build -q --release --offline --no-default-features --bin tpdecomp) >"$log" 2>&1; then
            cat "$log" >&2
            exit 1
        fi
        set -- "$binary" "$input" "$@" ;;
    py)
        set -- python3 "$root/de.py" "$input" "$@" ;;
    pyonly)
        export TPDECOMP_RUST=0
        set -- python3 "$root/de.py" "$input" "$@" ;;
    *)
        echo "de.sh: DE must be rs, py or pyonly, not ${DE}" >&2
        exit 2 ;;
esac

rm -rf "$output"
exec "$@" -p "$output"
