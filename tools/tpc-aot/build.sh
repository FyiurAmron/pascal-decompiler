#!/usr/bin/env bash
# Build a local runner from the same emu2 revision as tools/fetch_emu2.sh.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
case "${1-}:$#" in
    5.5:1)  tp="${TP55_DIR:-$root/tools/tp55}" ;;
    7.0:1)  tp="${TP70_DIR:-$root/tools/tp70}" ;;
    7.01:1) tp="${TP701_DIR:-$root/tools/tp701}" ;;
    *) echo "usage: $0 {5.5|7.0|7.01}" >&2; exit 2 ;;
esac
if [[ ! -r "$tp/TPC.EXE" ]]; then
    echo "Missing compiler: $tp/TPC.EXE" >&2
    exit 1
fi

base="$root/build/tmp/tpc-aot"
out="$base/$1"
mkdir -p "$out"
work="$(mktemp -d "$out/build.XXXXXXXX")"
trap 'rm -rf "$work"' EXIT

# Export only committed sources, even when the checkout has local edits.
commit=9d8698d06e67359bc8b230c2d19d5b1503e60819
src="${EMU2_SRC:-$root/build/tmp/emu2/src}"
if [[ -z "${EMU2_SRC:-}" && ! -d "$src" ]]; then
    src="$work/upstream"
    git init -q "$src"
    git -C "$src" fetch -q --depth 1 https://github.com/dmsc/emu2.git "$commit"
fi
git -C "$src" archive "$commit" | tar -x -C "$work"

CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$base/target}" cargo run --locked --offline --release \
    --manifest-path "$here/Cargo.toml" -- "$tp/TPC.EXE" "$work/src/tpc.inc"

# execute() restarts every timer tick. Only the first CS is the entry CS.
patch -s --fuzz=0 "$work/src/cpu.c" <<'PATCH'
@@ -419,3 +419,8 @@
+static int tpc_stats;
+static unsigned long long tpc_blocks, tpc_fallback;
+
 static void next_instruction(void)
 {
+    if(tpc_stats)
+        ++tpc_fallback;
     start_ip = ip;
@@ -2598,3 +2603,25 @@
+static uint16_t tpc_load_seg;
+#include "tpc.inc"
+
+static void tpc_report(void)
+{
+    fprintf(stderr, "TPC_AOT blocks=%llu fallback=%llu\n", tpc_blocks, tpc_fallback);
+}
+
 void execute(void)
 {
+    static int tpc_started;
+    if(!tpc_started)
+    {
+        tpc_load_seg = sregs[CS] - TPC_ENTRY_CS;
+        tpc_started = 1;
+        const char *stats = getenv("TPC_AOT_STATS");
+        if(stats && stats[0] == '1' && !stats[1])
+        {
+            tpc_stats = 1;
+            atexit(tpc_report);
+        }
+    }
+    const int translate = !debug_active(debug_cpu) && !ins_per_ms;
+
     for(; !exit_cpu;)
@@ -2615,2 +2642,9 @@
         handle_irq();
+        if(translate && !TF && !irq_mask && segment_override == NoSeg &&
+           tpc_dispatch())
+        {
+            if(tpc_stats)
+                ++tpc_blocks;
+            continue;
+        }
         next_instruction();
PATCH

make -s -C "$work" NO_LTO=1 EXTRA_CFLAGS="-Wall -Werror=implicit-function-declaration" emu2
mv "$work/emu2" "$out/emu2"
echo "$out/emu2"
