#!/usr/bin/env bash
# Translate one local TPC image and build its native Linux runner.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
usage() {
    echo "usage: $0 5.0|5.5|7.0|7.01" >&2
    echo "       $0 TPC.EXE OUTPUT" >&2
    exit 2
}
install_dir=
if [[ $# == 1 ]]; then
    # Install beside the compiler, where tpdecomp looks for the runner.
    case "$1" in
        5.0) install_dir="${TP50_DIR:-$root/tools/tp50}" ;;
        5.5) install_dir="${TP55_DIR:-$root/tools/tp55}" ;;
        7.0) install_dir="${TP70_DIR:-$root/tools/tp70}" ;;
        7.01) install_dir="${TP701_DIR:-$root/tools/tp701}" ;;
        *) usage ;;
    esac
    set -- "$install_dir/TPC.EXE" "$root/build/tmp/tpc-static/${1//./}/tpc"
elif [[ $# != 2 || -z $2 ]]; then
    usage
fi
if [[ ! -f $1 || ! -r $1 ]]; then
    echo "Missing compiler: $1" >&2
    exit 1
fi
opt="${TPC_STATIC_OPT--O0}"
case "$opt" in
    -O[0123gsz]) ;;
    *) echo "TPC_STATIC_OPT must be -O0, -O1, -O2, -O3, -Og, -Os or -Oz" >&2; exit 2 ;;
esac

exe="$(realpath -- "$1")"
out="$(realpath -m -- "$2")"
if [[ $out != "$root/build/tmp/"* || -d $out || $out -ef $exe ]]; then
    echo "Choose a separate output file under $root/build/tmp/" >&2
    exit 2
fi
if [[ -e $out.gen && ! -f $out.gen/manifest.tsv ]]; then
    echo "Refusing to replace unrelated path: $out.gen" >&2
    exit 2
fi
mkdir -p "$(dirname "$out")"
work="$(mktemp -d "$root/build/tmp/tpc-static.XXXXXXXX")"
trap 'rm -rf "$work"' EXIT
export TMPDIR="$work"
export CARGO_TARGET_DIR="$root/build/tmp/tpc-static/target"

# A silently ignored musttail would leak host stack frames on guest loops.
cc="${CC:-clang}"
if [[ -z ${CC:-} ]] && ! command -v clang >/dev/null; then
    cc=gcc
fi
flags=(-std=gnu11 -Werror=attributes "$opt" -iquote "$here/runtime")
"$cc" "${flags[@]}" -x c -c -o /dev/null - <<'C'
#if !defined(__linux__) || !defined(__x86_64__) || !__has_attribute(musttail)
#error "Requires x86-64 Linux Clang or GCC 15+ with musttail"
#endif
void next(void);
void block(void) { __attribute__((musttail)) return next(); }
C

cargo run --offline --locked --manifest-path "$here/Cargo.toml" \
    --bin tpc-static -- "$exe" "$work/gen"

# Each generated chunk gets its own compiler process. Keep only one active
# and avoid whole-program optimization across thousands of block functions.
(
    cd "$work"
    limit="$(ulimit -Sv)"
    if [[ $limit == unlimited || $limit -gt 1048576 ]]; then
        ulimit -Sv 1048576
    fi
    "$cc" "${flags[@]}" -c "$here"/runtime/*.c gen/*.c
    "$cc" -o runner ./*.o
)
if [[ -e $out.gen ]]; then
    mv -T "$out.gen" "$work/previous"
fi
mv -T "$work/gen" "$out.gen"
mv -T "$work/runner" "$out"
if [[ -n $install_dir ]]; then
    # Replace the record last, so it never names another runner.
    rm -f "$install_dir/tpc.sha256"
    install -m755 "$out" "$install_dir/tpc"
    sha256sum < "$exe" | cut -d' ' -f1 > "$install_dir/tpc.sha256"
    out="$install_dir/tpc"
fi
echo "$out"
