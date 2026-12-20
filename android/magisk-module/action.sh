#!/system/bin/sh
# Kirins;Gate Magisk / KernelSU / APatch Manager Action button

MODDIR="${0%/*}"
BIN="$MODDIR/bin/kirinsgate-android"
export KIRINSGATE_DIR="/data/adb/kirinsgate"

if [ ! -x "$BIN" ]; then
    echo "Kirins;Gate binary not found: $BIN"
    exit 1
fi

"$BIN" status
