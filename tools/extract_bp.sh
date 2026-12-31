#!/usr/bin/env bash
# Protected DOS targets require BPC and the matching DPMI host and RTL.
set -euo pipefail
cd "$(dirname "$0")"
for version in 70 701; do
    out="bp$version"
    mkdir -p "$out"
    for package in BPC DPMISYS PTPL BGI TVISION; do
        zip=(bpo"$version".all/[Dd]isk*/"$package".ZIP)
        case "$package" in
            BPC) files=(BPC.EXE);;
            DPMISYS) files=(DPMI16BI.OVL RTM.EXE);;
            PTPL) files=(TPP.TPL);;
            *) files=('*.TPP');;
        esac
        unzip -nq "${zip[0]}" "${files[@]}" -d "$out"
    done
done
(cd .. && sha256sum -c tools/bp.sha256)
