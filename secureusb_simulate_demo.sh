#!/usr/bin/env bash
# secureusb_simulate_demo.sh  -- demo that protects (does NOT release)
# Usage: sudo /home/rachit/Desktop/secureusb_simulate_demo.sh

set -eu

# choose a sandbox SID to simulate (use one that exists)
SID=$(ls -1 /var/lib/secureusb/sandbox 2>/dev/null | head -n1 || true)
if [ -z "$SID" ]; then
  echo "[!] No sandbox found under /var/lib/secureusb/sandbox; create one first."
  exit 1
fi

QUAR="/usr/local/bin/secureusb_network_quarantine.sh"
LOGDIR="/var/log/secureusb"
mkdir -p "$LOGDIR"

echo "=== DEMO START ==="
echo "[*] Using SID = $SID"
echo "[*] Starting exfil detector simulation..."

# simulate a burst of honeyfile accesses (so exfil detector or manual test can be triggered)
# (this is optional — if your exfil detector uses inotify you can cat a file repeatedly to simulate)
for i in $(seq 1 40); do
  # try to touch a file in the sandbox merged dir to emulate access
  if [ -d "/var/lib/secureusb/sandbox/$SID/merged" ]; then
    printf "%s\n" "$i" > "/var/lib/secureusb/sandbox/$SID/merged/simulated_access_$i.txt" 2>/dev/null || true
  fi
done

# Force a real quarantine (protect). NOTE: we intentionally DO NOT call 'release' here.
if [ -x "$QUAR" ]; then
  echo "[*] FORCING REAL QUARANTINE NOW!"
  sudo "$QUAR" protect "$SID" "Demo forced quarantine"
  echo "[*] Quarantine should NOW be active. Check your GUI."
  echo "[*] The demo script will exit and quarantine will remain until you release from GUI."
else
  echo "[!] quarantine script not found or not executable: $QUAR"
fi

echo "=== DEMO END ==="
