#!/usr/bin/env bash
# /usr/local/bin/secureusb_network_quarantine.sh
# Reactive Network Isolation (RNI)

ACTION="$1"
SID="$2"
REASON="$3"

LOG="/var/log/secureusb/network_quarantine.log"
STATE_FILE="/var/run/secureusb_netquar_${SID}.state"

mkdir -p /var/run

log(){
    echo "$(date) [NETQUAR] $1" >> "$LOG"
}

protect() {
    log "Activating network quarantine for SID=$SID Reason=$REASON"

    # Block all outbound traffic (simple safe DROP)
    sudo iptables -A OUTPUT -j DROP

    echo "active" > "$STATE_FILE"

    # Add tamper-proof log entry
    /usr/local/bin/secureusb_logchain.sh add "{\"action\":\"NET_QUARANTINE\",\"sid\":\"$SID\",\"reason\":\"$REASON\"}"
}

release() {
    if [ -f "$STATE_FILE" ]; then
        log "Releasing network quarantine for SID=$SID"

        # Remove all iptables rules (flush). Use cautiously.
        sudo iptables -F

        rm -f "$STATE_FILE"

        /usr/local/bin/secureusb_logchain.sh add "{\"action\":\"NET_RELEASE\",\"sid\":\"$SID\"}"
    else
        log "Release requested but no quarantine state for SID=$SID"
    fi
}

case "$ACTION" in
    protect)
        protect
        ;;
    release)
        release
        ;;
    *)
        echo "Usage: $0 protect|release SID [reason]"
        ;;
esac
