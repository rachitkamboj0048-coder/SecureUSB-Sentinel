#!/usr/bin/env bash
# /usr/local/bin/secureusb_sandbox.sh

DEV="$1"
SID="$2"

BASE="/var/lib/secureusb/sandbox/$SID"
LOWER="$BASE/lower"
UPPER="$BASE/upper"
WORK="$BASE/work"
MERGED="$BASE/merged"
FORENSICS="/var/lib/secureusb/forensics"

mkdir -p "$LOWER" "$UPPER" "$WORK" "$MERGED" "$FORENSICS"

# Mount USB read-only
if ! sudo mount -o ro "$DEV" "$LOWER" 2>/dev/null; then
  echo "$(date) [SANDBOX] ERROR: Could not mount $DEV" >> /var/log/secureusb/sandbox.log
  exit 1
fi

# Upper layer in RAM
sudo mount -t tmpfs tmpfs "$UPPER"

# Overlay mount
sudo mount -t overlay overlay -o lowerdir="$LOWER",upperdir="$UPPER",workdir="$WORK" "$MERGED"

echo "$(date) [SANDBOX] Mounted overlay for SID=$SID" >> /var/log/secureusb/sandbox.log

# Keep sandbox alive for analysis
sleep 60  # 1 minute

# Archive all attempted writes (malicious writes will appear here)
sudo tar -czf "$FORENSICS/forensic_${SID}.tar.gz" -C "$UPPER" . 2>/dev/null

# Clean up
sudo umount "$MERGED" 2>/dev/null
sudo umount "$UPPER" 2>/dev/null
sudo umount "$LOWER" 2>/dev/null

sudo rm -rf "$BASE"

echo "$(date) [SANDBOX] Cleaned up SID=$SID" >> /var/log/secureusb/sandbox.log
exit 0
