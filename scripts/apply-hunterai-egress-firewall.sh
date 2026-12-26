#!/usr/bin/env bash
# Apply a narrow IPv4 egress policy to the HunterAI app container.
# Requires rootful Docker using the iptables DOCKER-USER chain.
set -euo pipefail

APP_IPV4="172.30.0.3"
CHAIN="HUNTERAI_EGRESS"
GUARD_COMMENT="HUNTERAI_EGRESS_REBUILD_GUARD"
IPTABLES_BIN="iptables"
DRY_RUN=0

if (( $# == 1 )); then
  if [[ "$1" == "--dry-run" ]]; then
    DRY_RUN=1
  else
    echo "Usage: $0 [--dry-run]" >&2
    exit 2
  fi
elif (( $# != 0 )); then
  echo "Usage: $0 [--dry-run]" >&2
  exit 2
fi

run_iptables() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '%s ' "$IPTABLES_BIN" "$@"
    printf '\n'
  else
    "$IPTABLES_BIN" "$@"
  fi
}

if [[ "$DRY_RUN" -eq 0 ]]; then
  if [[ "$EUID" -ne 0 ]]; then
    echo "Run this script as root (for example, sudo $0)." >&2
    exit 1
  fi
  if ! command -v "$IPTABLES_BIN" >/dev/null 2>&1; then
    echo "iptables was not found. This policy requires Docker's iptables DOCKER-USER chain." >&2
    exit 1
  fi
  if ! "$IPTABLES_BIN" -S DOCKER-USER >/dev/null 2>&1; then
    echo "DOCKER-USER chain is unavailable. Start rootful Docker with its iptables backend; no rules were changed." >&2
    exit 1
  fi
  if ! "$IPTABLES_BIN" -N "$CHAIN" 2>/dev/null; then
    "$IPTABLES_BIN" -S "$CHAIN" >/dev/null 2>&1 || {
      echo "Unable to create or inspect $CHAIN; no policy was applied." >&2
      exit 1
    }
  fi
else
  run_iptables -N "$CHAIN"
fi

# Install a temporary fail-closed guard before changing the live policy chain.
# If any later command fails, this DROP remains in DOCKER-USER and prevents
# the app from escaping through a partially rebuilt or empty chain.
if [[ "$DRY_RUN" -eq 1 ]]; then
  run_iptables -I DOCKER-USER 1 -s "$APP_IPV4/32" -m comment --comment "$GUARD_COMMENT" -j DROP
else
  if ! "$IPTABLES_BIN" -C DOCKER-USER -s "$APP_IPV4/32" -m comment --comment "$GUARD_COMMENT" -j DROP >/dev/null 2>&1; then
    "$IPTABLES_BIN" -I DOCKER-USER 1 -s "$APP_IPV4/32" -m comment --comment "$GUARD_COMMENT" -j DROP
  fi
fi

run_iptables -F "$CHAIN"

# Deny non-public IPv4 destinations before accepting established flows. This
# also terminates pre-existing connections to private or special-use networks
# when the policy is applied, rather than letting conntrack bypass the denies.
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
  run_iptables -A "$CHAIN" -d "$cidr" -j DROP
done

run_iptables -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
run_iptables -A "$CHAIN" -p tcp -m multiport --dports 80,443 -j ACCEPT
run_iptables -A "$CHAIN" -j DROP

# Put the complete policy ahead of the temporary guard, then remove the guard.
# The jump is added only once, so repeated executions do not accumulate rules.
if [[ "$DRY_RUN" -eq 1 ]]; then
  run_iptables -D DOCKER-USER -s "$APP_IPV4/32" -j "$CHAIN"
  run_iptables -I DOCKER-USER 1 -s "$APP_IPV4/32" -j "$CHAIN"
  run_iptables -D DOCKER-USER -s "$APP_IPV4/32" -m comment --comment "$GUARD_COMMENT" -j DROP
  echo "Dry run complete; no firewall changes were made."
else
  # With the guard still active, remove any stale/duplicate jumps and install
  # exactly one jump at position 1 so host rules cannot precede this policy.
  while "$IPTABLES_BIN" -C DOCKER-USER -s "$APP_IPV4/32" -j "$CHAIN" >/dev/null 2>&1; do
    "$IPTABLES_BIN" -D DOCKER-USER -s "$APP_IPV4/32" -j "$CHAIN"
  done
  "$IPTABLES_BIN" -I DOCKER-USER 1 -s "$APP_IPV4/32" -j "$CHAIN"
  "$IPTABLES_BIN" -D DOCKER-USER -s "$APP_IPV4/32" -m comment --comment "$GUARD_COMMENT" -j DROP
  echo "HunterAI app egress policy applied to $APP_IPV4."
fi
