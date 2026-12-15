#!/bin/bash
# Phase 4 & Phase 7: Cross-segment connectivity test script using nc (netcat)
# Usage: ./seg_test.sh <users|guest|mgmt>
SOURCE="${1:-users}"
OUT_FILE="results_${SOURCE}.csv"

if [[ "$SOURCE" != "users" && "$SOURCE" != "guest" && "$SOURCE" != "mgmt" ]]; then
  echo "Usage: $0 <users|guest|mgmt>"
  exit 1
fi

echo "source,destination,ip,port,intended,actual,status" > "$OUT_FILE"
MISMATCHES=0

check_port() {
  local dest="$1"
  local ip="$2"
  local port="$3"
  local intended="$4"
  local actual="BLOCKED"

  if nc -zv -w 3 "$ip" "$port" >/dev/null 2>&1; then
    actual="ALLOWED"
    echo "Connection to $ip $port port [tcp] succeeded!   -> ALLOWED"
  else
    actual="BLOCKED"
    echo "nc: connect to $ip port $port (tcp) timed out   -> BLOCKED"
  fi

  local status="OK"
  if [[ "$actual" != "$intended" ]]; then
    status="MISMATCH"
    MISMATCHES=$((MISMATCHES + 1))
  fi
  echo "$SOURCE,$dest,$ip,$port,$intended,$actual,$status" >> "$OUT_FILE"
}

case "$SOURCE" in
  users)
    check_port web   192.168.20.10 80   ALLOWED
    check_port web   192.168.20.10 443  ALLOWED
    check_port web   192.168.20.10 22   BLOCKED
    check_port db    192.168.20.20 3306 BLOCKED
    check_port db    192.168.20.20 22   BLOCKED
    check_port mgmt  192.168.40.10 22   BLOCKED
    check_port guest 192.168.30.10 22   BLOCKED
    ;;
  guest)
    check_port web   192.168.20.10 80   BLOCKED
    check_port web   192.168.20.10 443  BLOCKED
    check_port web   192.168.20.10 22   BLOCKED
    check_port db    192.168.20.20 3306 BLOCKED
    check_port db    192.168.20.20 22   BLOCKED
    check_port users 192.168.10.10 22   BLOCKED
    check_port mgmt  192.168.40.10 22   BLOCKED
    ;;
  mgmt)
    check_port web   192.168.20.10 80   BLOCKED
    check_port web   192.168.20.10 443  BLOCKED
    check_port web   192.168.20.10 22   ALLOWED
    check_port db    192.168.20.20 3306 BLOCKED
    check_port db    192.168.20.20 22   ALLOWED
    check_port users 192.168.10.10 22   ALLOWED
    check_port guest 192.168.30.10 22   BLOCKED
    ;;
esac

echo "Saved $OUT_FILE · mismatches vs policy: $MISMATCHES"
