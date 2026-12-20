#!/system/bin/sh
# Kirins;Gate Magisk / KernelSU / APatch late_start service script

MODDIR="${0%/*}"
BIN="$MODDIR/bin/kirinsgate-android"
DATA_DIR="/data/adb/kirinsgate"
LOG_FILE="$DATA_DIR/service.log"

# Wait for Android boot to complete (up to 180 seconds).
wait_count=0
while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$wait_count" -lt 90 ]; do
    sleep 2
    wait_count=$((wait_count + 1))
done

# Give netd and storage a brief moment after boot_completed.
sleep 3

mkdir -p "$DATA_DIR"
chmod 0755 "$DATA_DIR"

if [ ! -x "$BIN" ]; then
    echo "$(date '+%Y-%m-%d %H:%M:%S') [service] missing or non-executable binary: $BIN" >> "$LOG_FILE"
    exit 1
fi

export KIRINSGATE_DIR="$DATA_DIR"
export SSL_CERT_DIR="/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts"

# Background watchdog loop with bounded backoff; exits cleanly on code 0 or module removal/disable.
(
    backoff=2
    max_backoff=60
    while true; do
        if [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ] || [ ! -x "$BIN" ]; then
            echo "$(date '+%Y-%m-%d %H:%M:%S') [service] module disabled or removed; stopping watchdog" >> "$LOG_FILE"
            exit 0
        fi

        start_ts="$(date +%s)"
        echo "$(date '+%Y-%m-%d %H:%M:%S') [service] starting kirinsgate-android daemon" >> "$LOG_FILE"
        "$BIN" daemon >> "$LOG_FILE" 2>&1
        rc=$?
        end_ts="$(date +%s)"
        ran=$((end_ts - start_ts))

        if [ "$rc" -eq 0 ]; then
            echo "$(date '+%Y-%m-%d %H:%M:%S') [service] daemon exited cleanly (rc=0); not restarting" >> "$LOG_FILE"
            exit 0
        fi

        # Reset backoff if the daemon stayed healthy for at least 60 seconds.
        if [ "$ran" -ge 60 ]; then
            backoff=2
        fi

        echo "$(date '+%Y-%m-%d %H:%M:%S') [service] daemon exited with rc=$rc after ${ran}s; restarting in ${backoff}s" >> "$LOG_FILE"
        sleep "$backoff"
        backoff=$((backoff * 2))
        if [ "$backoff" -gt "$max_backoff" ]; then
            backoff="$max_backoff"
        fi
    done
) >/dev/null 2>&1 &
