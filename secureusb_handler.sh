#!/usr/bin/env bash
# /usr/local/bin/secureusb_handler.sh

SYS_PATH="$1"
LOG="/var/log/secureusb/handler.log"

info=$(udevadm info -q property -p "$SYS_PATH")
vid=$(echo "$info" | grep '^ID_VENDOR_ID=' | cut -d= -f2 || echo "")
pid=$(echo "$info" | grep '^ID_MODEL_ID=' | cut -d= -f2 || echo "")
serial=$(echo "$info" | grep '^ID_SERIAL_SHORT=' | cut -d= -f2 || echo "")

echo "$(date) USB detected: $vid:$pid:$serial" >> "$LOG"

POLICY="/etc/secureusb/policy/whitelist.conf"

if grep -qiE "^${vid}:${pid}:${serial}" "$POLICY" || grep -qiE "^${vid}:${pid}:\*" "$POLICY"; then
    echo "$(date) Allowed USB" >> "$LOG"
    exit 0
fi

echo "$(date) UNTRUSTED USB detected" >> "$LOG"

/usr/local/bin/secureusb_scan.sh "$SYS_PATH" "$vid" "$pid" "$serial" &
