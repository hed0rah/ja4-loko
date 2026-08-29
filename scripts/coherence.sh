#!/usr/bin/env bash
#
# coherence.sh - measure cross-layer spoof residue.
#
# Forges JA4 (TLS, via uTLS) and JA4T (TCP, via the eBPF egress rewriter) at the same
# time against the ja4-loko server + sensor, then reports which JA4T fields were
# successfully forged and which still leak the real host stack. The leak is the whole
# point: JA4 can be made to say "Chrome", but Phase A cannot forge the TCP option
# ORDER, so the transport layer still says Linux.
#
# Runs on loopback for simplicity (a veth pair across netns is the realistic variant;
# loopback skips checksum validation but the fingerprints are identical). Needs root.
#
# Usage: sudo scripts/coherence.sh [tls_profile] [tcp_profile]
#   defaults: chrome windows

set -euo pipefail

TLS_PROFILE="${1:-chrome}"
TCP_PROFILE="${2:-windows}"
PORT=19443
ADDR="127.0.0.1:${PORT}"

if [[ $EUID -ne 0 ]]; then
  echo "needs root (sensor + egress rewriter)" >&2
  exit 1
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$(mktemp -d)"
export GOTOOLCHAIN=local
echo "building..."
( cd "$ROOT" && go build -o "$BIN/ja4-loko" ./cmd/ja4-loko \
                       && go build -o "$BIN/loko-tcspoof" ./cmd/loko-tcspoof \
                       && go build -o "$BIN/loko-spoof" ./cmd/loko-spoof )

cleanup() {
  [[ -n "${TCSPOOF_PID:-}" ]] && kill "$TCSPOOF_PID" 2>/dev/null || true
  [[ -n "${SRV_PID:-}" ]] && kill "$SRV_PID" 2>/dev/null || true
  rm -rf "$BIN"
}
trap cleanup EXIT

# server + JA4T ingress sensor
"$BIN/ja4-loko" -addr "$ADDR" -iface lo >/dev/null 2>&1 &
SRV_PID=$!
sleep 1

# JA4T egress rewriter forging the target OS values
RWLOG="$(mktemp)"
"$BIN/loko-tcspoof" -iface lo -profile "$TCP_PROFILE" >"$RWLOG" 2>&1 &
TCSPOOF_PID=$!
sleep 1
TARGET="$(grep -oE '[0-9]+_[0-9-]+_[0-9]+_[0-9]+' "$RWLOG" | head -1)"

# forge JA4 (TLS) with uTLS and read back all three layers over that connection
OUT="$("$BIN/loko-spoof" -target "$ADDR" -tls "$TLS_PROFILE" -authority example.com)"
JA4="$(awk '/JA4  observed/{print $3}' <<<"$OUT")"
JA4T="$(awk '/JA4T observed/{print $3}' <<<"$OUT")"

# split JA4T into fields: window _ order _ mss _ wscale
IFS=_ read -r ow oo om ows <<<"$JA4T"
IFS=_ read -r tw to tm tws <<<"$TARGET"

mark() { [[ "$1" == "$2" ]] && echo "forged " || echo "LEAK  "; }

echo
echo "================ cross-layer coherence ================"
printf "claimed:   TLS = %s        TCP target = %s\n" "$TLS_PROFILE" "$TCP_PROFILE"
echo
printf "JA4  (TLS)   %s\n" "$JA4"
printf "             -> forged to the %s ClientHello\n" "$TLS_PROFILE"
echo
printf "JA4T (TCP)   observed %s\n" "$JA4T"
printf "             target   %s\n" "$TARGET"
printf "  window     %-6s %s vs %s\n" "$(mark "$ow" "$tw")" "$ow" "$tw"
printf "  opt order  %-6s %s vs %s\n" "$(mark "$oo" "$to")" "$oo" "$to"
printf "  mss        %-6s %s vs %s\n" "$(mark "$om" "$tm")" "$om" "$tm"
printf "  wscale     %-6s %s vs %s\n" "$(mark "$ows" "$tws")" "$ows" "$tws"
echo
if [[ "$oo" != "$to" ]]; then
  echo "VERDICT: INCOHERENT. JA4 says $TLS_PROFILE and window/mss/wscale were forced"
  echo "toward $TCP_PROFILE, but the TCP option order ($oo) still spells the real host"
  echo "stack. A defender correlating layers catches the spoof on this residue."
else
  echo "VERDICT: option order also matches (Phase B territory)."
fi
echo "======================================================="
rm -f "$RWLOG"
