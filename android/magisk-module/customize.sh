#!/system/bin/sh
# Kirins;Gate Magisk / KernelSU / APatch module installer

if [ "$ARCH" != "arm64" ]; then
    abort "! Kirins;Gate requires an arm64 (aarch64) device (detected ARCH=$ARCH)."
fi

ui_print "- Installing Kirins;Gate Root Daemon (arm64)..."

DATA_DIR="/data/adb/kirinsgate"
mkdir -p "$DATA_DIR"
chmod 0755 "$DATA_DIR"

if [ -f "$MODPATH/bin/kirinsgate-android" ]; then
    set_perm "$MODPATH/bin/kirinsgate-android" 0 0 0755
fi
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755

ui_print "- Data directory: $DATA_DIR"
ui_print "- Reboot to start Kirins;Gate Root Daemon."
