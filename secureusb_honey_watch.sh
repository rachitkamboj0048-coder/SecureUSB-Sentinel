#!/usr/bin/env bash
# /usr/local/bin/secureusb_honey_watch.sh
# Watches honeytoken directory and triggers quarantine on access

HONEY_DIR="$1"
SID="$2"
LOG="/var/log/secureusb/honey.log"

# ensure directory exists
if [ ! -d "$HONEY_DIR" ]; then
  echo "$(date) Couldn't watch $HONEY_DIR: No such file or directory"
  exit 1
fi

echo "Setting up watches."
inotifywait -m -e open -e access --format '%T|%w%f|%e' --timefmt '%Y-%m-%d %H:%M:%S' "$HONEY_DIR" |
while IFS='|' read -r timestamp filepath event; do
    echo "$timestamp [HONEY] File accessed: $filepath Event: $event SID=$SID" >> "$LOG"

    # Append to tamper-evident chain
    /usr/local/bin/secureusb_logchain.sh add "{\"action\":\"HONEY_ACCESS\",\"sid\":\"$SID\",\"file\":\"$filepath\",\"event\":\"$event\",\"ts\":\"$timestamp\"}"

    # Trigger reactive network quarantine
    /usr/local/bin/secureusb_network_quarantine.sh protect "$SID" "Honeytoken accessed: $filepath"
done
