#!/usr/bin/env bash
# Read-only verification of the live HunterAI IPv4 egress policy.
# Requires rootful Docker's iptables backend and the DOCKER-USER chain.
set -euo pipefail

APP_IPV4="172.30.0.3"
CHAIN="HUNTERAI_EGRESS"
IPTABLES_BIN="${IPTABLES_BIN:-iptables}"

fail() {
  echo "Egress policy verification failed: $*" >&2
  exit 1
}

if ! command -v "$IPTABLES_BIN" >/dev/null 2>&1; then
  fail "iptables was not found."
fi

if ! "$IPTABLES_BIN" -C DOCKER-USER -s "$APP_IPV4/32" -j "$CHAIN" >/dev/null 2>&1; then
  fail "DOCKER-USER does not contain the HunterAI app hook for $APP_IPV4."
fi

actual_rules="$("$IPTABLES_BIN" -S "$CHAIN" 2>/dev/null)" || fail "chain $CHAIN is unavailable."
actual_rules="$(printf '%s\n' "$actual_rules" | grep '^-A ' || true)"

expected_rules=()
for cidr in \
  0.0.0.0/8 \
  10.0.0.0/8 \
  100.64.0.0/10 \
  127.0.0.0/8 \
  169.254.0.0/16 \
  172.16.0.0/12 \
  192.0.0.0/24 \
  192.0.2.0/24 \
  192.88.99.0/24 \
  192.168.0.0/16 \
  198.18.0.0/15 \
  198.51.100.0/24 \
  203.0.113.0/24 \
  224.0.0.0/4 \
  240.0.0.0/4 \
  255.255.255.255/32
do
  expected_rules+=("-A $CHAIN -d $cidr -j DROP")
done
expected_rules+=(
  "-A $CHAIN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
  "-A $CHAIN -p tcp -m multiport --dports 80,443 -j ACCEPT"
  "-A $CHAIN -j DROP"
)

mapfile -t actual_lines <<< "$actual_rules"
if (( ${#actual_lines[@]} != ${#expected_rules[@]} )); then
  fail "expected ${#expected_rules[@]} chain rules, found ${#actual_lines[@]}; inspect with iptables -S $CHAIN."
fi

for index in "${!expected_rules[@]}"; do
  if [[ "${actual_lines[$index]}" != "${expected_rules[$index]}" ]]; then
    fail "rule $((index + 1)) differs from the expected policy; inspect with iptables -S $CHAIN."
  fi
done

echo "HunterAI egress policy is present and matches the expected IPv4 rules for $APP_IPV4."
echo "This check is read-only; it does not validate IPv6, provider reachability, or host reboot persistence."
