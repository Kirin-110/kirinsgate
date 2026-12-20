#!/system/bin/sh
# Kirins;Gate Magisk / KernelSU / APatch uninstall cleanup script

DATA_DIR="/data/adb/kirinsgate"

# Stop running kirinsgate-android daemon cleanly first.
if command -v pkill >/dev/null 2>&1; then
    pkill -TERM -x kirinsgate-android >/dev/null 2>&1 || true
    sleep 1
    pkill -KILL -x kirinsgate-android >/dev/null 2>&1 || true
elif command -v killall >/dev/null 2>&1; then
    killall -TERM kirinsgate-android >/dev/null 2>&1 || true
    sleep 1
    killall -KILL kirinsgate-android >/dev/null 2>&1 || true
fi

cleanup_chain() {
    bin="$1"
    chain="$2"
    if ! command -v "$bin" >/dev/null 2>&1; then
        return
    fi
    i=0
    while [ "$i" -lt 8 ]; do
        "$bin" -w -D OUTPUT -j "$chain" >/dev/null 2>&1 || break
        i=$((i + 1))
    done
    "$bin" -w -F "$chain" >/dev/null 2>&1 || true
    "$bin" -w -X "$chain" >/dev/null 2>&1 || true
}

cleanup_chain iptables KG_OUT
cleanup_chain ip6tables KG_OUT6

rm -f "$DATA_DIR/panel.json" \
      "$DATA_DIR/kirinsgate.lock" \
      "$DATA_DIR/canary-pid.json"
