#!/usr/bin/env bash
# /usr/local/bin/secureusb_exfil_detect.sh
# Simple rate-based exfiltration detector
# Usage: secureusb_exfil_detect.sh <mount_path> <session_id>

MOUNT="$1"
SID="$2"
LOG_DIR="/var/log/secureusb"
LOG="$LOG_DIR/exfil_${SID}.log"
CHAIN="/usr/local/bin/secureusb_logchain.sh"
QUARANTINE="/usr/local/bin/secureusb_network_quarantine.sh"

# Parameters you can tune
WINDOW_SECONDS=5        # sliding window in seconds
THRESH_EVENTS=20        # number of access events in WINDOW_SECONDS to trigger alert
MIN_BYTES_THRESHOLD=$((5 * 1024 * 1024)) # optional: bytes read >= 5 MB in initial period

# helper to ensure network quarantine is invoked when exfil is detected
_secureusb_trigger_quar() {
    # Try common variable names used for SID in different scripts
    for v in SID USBID SESSIONID ID; do
        # safely evaluate variable by name
        val=$(eval "echo \\$$v")
        if [ -n "$val" ]; then
            /usr/local/bin/secureusb_network_quarantine.sh activate "$val" "Exfil detection" || true
            return 0
        fi
    done

    # Fallback: if first argument provided to caller looks like SID, use it
    if [ -n "$1" ]; then
        /usr/local/bin/secureusb_network_quarantine.sh activate "$1" "Exfil detection" || true
    fi
    return 0
}
# --- end helper ---

# Create log dir if missing
sudo mkdir -p "$LOG_DIR"
touch "$LOG"

# sanity checks
if [ -z "$MOUNT" ] || [ ! -d "$MOUNT" ]; then
  echo "$(date) [EXFIL] invalid mount path: $MOUNT" >> "$LOG"
  exit 1
fi

echo "$(date) [EXFIL] Starting watcher on $MOUNT (SID=$SID)" >> "$LOG"

# Use inotifywait to capture 'access' and 'open' events
inotifywait -m -r -e access -e open --format '%T|%w%f' --timefmt '%s' "$MOUNT" 2>/dev/null |
while IFS='|' read -r t filepath; do
  # append event timestamp (unix seconds) and file path
  echo "$t $filepath" >> "$LOG"
  now=$(date +%s)

  # count events in the sliding window (only count relevant lines)
  # this awk will examine the timestamp field (first field) in LOG
  count=$(awk -v now="$now" -v window="$WINDOW_SECONDS" \
            '$1 >= now - window {c++} END{print c+0}' "$LOG")

  if [ "$count" -ge "$THRESH_EVENTS" ]; then
    # logchain entry (if chain helper exists)
    if [ -x "$CHAIN" ]; then
      "$CHAIN" add "{\"action\":\"EXFIL_DETECTED\",\"sid\":\"$SID\",\"count\":$count,\"mount\":\"$MOUNT\"}" || true
    fi

    # trigger quarantine (best-effort)
    if [ -x "$QUARANTINE" ]; then
      "$QUARANTINE" protect "$SID" "Exfil detection: $count accesses in $WINDOW_SECONDS s" || true
    fi

    echo "$(date) [EXFIL] Triggered quarantine: $count events in $WINDOW_SECONDS s" >> "$LOG"

    # also call helper which tries other variable names
    _secureusb_trigger_quar "$SID" || true

    break
  fi
done

echo "$(date) [EXFIL] watcher ended for SID=$SID" >> "$LOG"
exit 0
