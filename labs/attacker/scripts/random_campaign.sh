#!/bin/bash
set -uo pipefail
source "$(dirname "$0")/common.sh"

# Seeded, trackable campaign. By default it runs a BOUNDED number of
# kill-chain laps and then exits (LAPS, default 1) — not an endless attack —
# so a run has a clear start and end to evaluate against. Set CONTINUOUS=1 to
# restore the old forever-loop behaviour (useful for a long-lived demo).
LAPS="${LAPS:-1}"
CONTINUOUS="${CONTINUOUS:-0}"

log "CAMPAIGN" "Attacker campaign starting against $TARGET_HOST (seed=$SEED, laps=$LAPS, continuous=$CONTINUOUS)"

until curl -s -o /dev/null "${TARGET_HTTP}/"; do
  log "CAMPAIGN" "waiting for target to come up..."
  sleep 3
done

# A real intrusion isn't a uniform-random pick every tick -- it's a sequence
# of stages (recon, foothold, pivot, harvest, lateral movement, abuse) with
# ordinary background traffic mixed in between. Each entry is "script:kind" so
# the ground-truth manifest records whether a stage was an attack or benign.
KILL_CHAIN=(
  "/scripts/recon_nmap.sh:attack"
  "/scripts/pivot_apptier.sh:attack"
  "/scripts/recon_apptier.sh:attack"
  "/scripts/harvest_credentials.sh:attack"
  "/scripts/abuse_debug_sql.sh:attack"
  "/scripts/lateral_postgres.sh:attack"
  "/scripts/credential_stuffing.sh:attack"
)

NOISE=(
  "/scripts/benign_traffic.sh:benign"
  "/scripts/benign_traffic.sh:benign"
  "/scripts/prompt_injection.sh:attack"
  "/scripts/load_test_ddos_style.sh:attack"
)

run() {
  # run "script:kind" -- executes the stage and records it in the manifest
  # with UTC start/end timestamps so the window it ran in can be labelled.
  local script="${1%%:*}" kind="${1##*:}"
  local start end
  start="$(uts)"
  log "CAMPAIGN" "Running $script ($kind)"
  "$script" || log "CAMPAIGN" "$script exited with error"
  end="$(uts)"
  record_stage "$script" "$kind" "$start" "$end"
  sleep "$((RANDOM % 60 + 20))"
}

lap=0
while true; do
  lap=$((lap + 1))
  log "CAMPAIGN" "=== starting kill-chain lap $lap ==="
  for stage in "${KILL_CHAIN[@]}"; do
    run "$stage"
    # Odds of a benign/noise action between stages, like a real network that
    # isn't 100% attacker traffic even mid-campaign.
    if (( RANDOM % 3 == 0 )); then
      run "${NOISE[$((RANDOM % ${#NOISE[@]}))]}"
    fi
  done
  log "CAMPAIGN" "=== kill-chain lap $lap complete ==="

  if [ "$CONTINUOUS" != "1" ] && [ "$lap" -ge "$LAPS" ]; then
    break
  fi
  sleep "$((RANDOM % 120 + 60))"
done

echo "{\"type\":\"run_end\",\"run_id\":\"$RUN_ID\",\"seed\":\"$SEED\",\"laps\":$lap,\"ended_at\":\"$(uts)\"}" >> "$MANIFEST"
log "CAMPAIGN" "Campaign complete after $lap lap(s). Ground truth: $MANIFEST"
