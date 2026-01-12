#!/usr/bin/env bash
# /usr/local/bin/secureusb_scan.sh

SYS="$1"
VID="$2"
PID="$3"
SERIAL="$4"
LOG="/var/log/secureusb/scan.log"

echo "$(date) [SCAN] Starting scan for USB vid=$VID pid=$PID serial=$SERIAL" >> "$LOG"

# Try to detect device node from udev
devnode=$(udevadm info -q property -p "$SYS" 2>/dev/null | grep DEVNAME | cut -d= -f2)

# Fallback method if udev didn't return devnode
if [ -z "$devnode" ]; then
  devnode=$(lsblk -S -o NAME,TRAN | awk '/usb/ {print "/dev/"$1; exit}')
fi

if [ -z "$devnode" ]; then
  echo "$(date) [SCAN] ERROR: No block device found." >> "$LOG"
  exit 1
fi

SID="$(date +%s)-$RANDOM"

# Logchain entry
/usr/local/bin/secureusb_logchain.sh add "{\"action\":\"SCAN_START\",\"sid\":\"$SID\",\"devnode\":\"$devnode\"}"

# Start honeytoken monitor
nohup /usr/local/bin/secureusb_honey_watch.sh /opt/secureusb/honey "$SID" >/var/log/secureusb/honey_$SID.log 2>&1 &

# Start sandbox
nohup /usr/local/bin/secureusb_sandbox.sh "$devnode" "$SID" >/var/log/secureusb/sandbox_$SID.log 2>&1 &

# Small delay to let sandbox mount overlay
sleep 2

MERGED="/var/lib/secureusb/sandbox/$SID/merged"
if [ -d "$MERGED" ]; then
  nohup /usr/local/bin/secureusb_exfil_detect.sh "$MERGED" "$SID" >/var/log/secureusb/exfil_$SID.log 2>&1 &
fi

# Run antivirus scan (non-blocking)
nohup clamscan -r "$devnode" >/var/log/secureusb/clamscan_$SID.log 2>&1 &

echo "$(date) [SCAN] All components started for SID=$SID" >> "$LOG"
