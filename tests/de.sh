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
        log=$root/build/tmp/de-build.log
        binary=$root/build/target/release/tpdecomp
        mkdir -p "$root/build/tmp"
        # Keep cached builds quiet. Report elapsed time even if Cargo is
        # waiting for a lock or rebuilding due to a toolchain change.
        (
            prefix='de.sh: building tpdecomp'
            stop_progress() {
                kill "${timer:-}" 2>/dev/null || :
                if [ -z "$prefix" ]; then printf '\n' >&2; fi
                exit 0
            }
            trap stop_progress TERM
            while :; do
                sleep 1 &
                timer=$!
                wait "$timer"
                printf '%s.' "$prefix" >&2
                prefix=
            done
        ) &
        progress=$!
        trap 'kill "$progress" 2>/dev/null || :' EXIT
        status=0
        (cd "$root" && cargo build -q --release --offline --no-default-features --bin tpdecomp) >"$log" 2>&1 || status=$?
        kill "$progress" 2>/dev/null || :
        wait "$progress" 2>/dev/null || :
        trap - EXIT
        if [ "$status" -ne 0 ]; then
            cat "$log" >&2
            exit "$status"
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
