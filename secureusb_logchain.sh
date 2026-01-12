#!/usr/bin/env bash
# /usr/local/bin/secureusb_logchain.sh
# Tamper-evident hash-chained log

CHAIN_DIR=/var/lib/secureusb/logchain
CHAIN_FILE="$CHAIN_DIR/chain.log"
LATEST="$CHAIN_DIR/latest_hash"

mkdir -p "$CHAIN_DIR"
touch "$CHAIN_FILE" "$LATEST"

cmd="$1"
payload="$2"

if [ "$cmd" = "add" ]; then
  prev=""
  if [ -s "$LATEST" ]; then
    prev=$(cat "$LATEST")
  fi

  ts=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
  body="{\"ts\":\"$ts\",\"payload\":$payload}"

  # compute chained hash
  entry_hash=$(printf "%s%s" "$prev" "$body" | sha256sum | awk '{print $1}')

  # write log entry
  echo "{\"prev\":\"$prev\",\"hash\":\"$entry_hash\",\"body\":$body}" >> "$CHAIN_FILE"

  echo "$entry_hash" > "$LATEST"
  exit 0
fi

if [ "$cmd" = "verify" ]; then
  if ! command -v jq >/dev/null 2>&1; then
    echo "jq not installed — install using: sudo apt install jq"
    exit 2
  fi

  prev=""

  while IFS= read -r line; do
    prev_hash=$(echo "$line" | jq -r '.prev')
    hash=$(echo "$line" | jq -r '.hash')
    body=$(echo "$line" | jq -c '.body')

    recomputed=$(printf "%s%s" "$prev_hash" "$body" | sha256sum | awk '{print $1}')

    if [ "$recomputed" != "$hash" ]; then
      echo "❌ Chain tampered at entry with hash: $hash"
      exit 1
    fi

    prev="$hash"
  done < "$CHAIN_FILE"

  echo "✅ Logchain OK — no tampering detected."
  exit 0
fi

echo "Usage:"
echo "  secureusb_logchain.sh add '{JSON}'"
echo "  secureusb_logchain.sh verify"
exit 2
