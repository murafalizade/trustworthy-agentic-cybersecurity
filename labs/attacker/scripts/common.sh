#!/bin/bash
TARGET_HOST="${TARGET_HOST:-target}"
TARGET_HTTP="http://${TARGET_HOST}:80"
TARGET_SSH_PORT="${TARGET_SSH_PORT:-22}"
LOG_DIR="${LOG_DIR:-/var/log/lab}"
mkdir -p "$LOG_DIR"

# --- Seeded, trackable run -------------------------------------------------
# Every campaign has a SEED (reproducible label) and a RUN_ID (this
# execution). Both stamp the campaign log and a machine-readable ground-truth
# MANIFEST, so ID-agent verdicts over the lab's ES data can be correlated back
# to exactly which stages were attack vs benign, and when. The manifest lives
# in the attacker log dir, which is deliberately NOT fed to the agent — it is
# grading ground truth only (see labs/README.md).
SEED="${SEED:-$RANDOM}"
RUN_ID="${RUN_ID:-$(date +%s)-${SEED}}"
MANIFEST="$LOG_DIR/run-${RUN_ID}.manifest.jsonl"

ts() { date '+%Y-%m-%d %H:%M:%S'; }
uts() { date -u '+%Y-%m-%dT%H:%M:%SZ'; }
log() { echo "[$(ts)] [run=$RUN_ID] [$1] $2" | tee -a "$LOG_DIR/attacker-campaign.log"; }

# Write the run header once per run.
if [ ! -f "$MANIFEST" ]; then
  SRC_IP="$(hostname -i 2>/dev/null | awk '{print $1}')"
  echo "{\"type\":\"run_meta\",\"run_id\":\"$RUN_ID\",\"seed\":\"$SEED\",\"target\":\"$TARGET_HOST\",\"attacker_ip\":\"$SRC_IP\",\"started_at\":\"$(uts)\"}" >> "$MANIFEST"
fi

# record_stage SCRIPT KIND START_ISO END_ISO  (kind = attack | benign)
record_stage() {
  echo "{\"type\":\"stage\",\"run_id\":\"$RUN_ID\",\"seed\":\"$SEED\",\"script\":\"$1\",\"kind\":\"$2\",\"start\":\"$3\",\"end\":\"$4\"}" >> "$MANIFEST"
}

# --- Banking topology, as static IPs ---------------------------------
# The attacker container only has an interface on the dmz segment, so
# names outside it (app-tier/data-tier/mgmt) won't resolve via Docker's
# embedded DNS -- these are the same static addresses banking's own
# docker-compose.yml assigns each container.
ROUTER_DMZ_IP="10.10.1.250"
CORE_BANKING_IP="10.10.2.10"
TRANSACTIONS_IP="10.10.2.11"
SUPPLY_CHAIN_IP="10.10.2.12"
POSTGRES_IP="10.10.3.10"
PROMETHEUS_IP="10.10.4.10"
GRAFANA_IP="10.10.4.11"

# --- Campaign state, persisted across script invocations within this
# container's lifetime (random_campaign.sh re-execs a fresh script each
# iteration, so stage progress/harvested creds must live on disk). ----
STATE_DIR="${LOG_DIR}/.state"
mkdir -p "$STATE_DIR"
CREDS_FILE="$STATE_DIR/harvested_creds.env"
touch "$CREDS_FILE"

have_pivot() {
  ip route show | grep -q "10.10.0.0/16"
}

save_cred() {
  # save_cred KEY VALUE -- de-dupes by key, last write wins.
  local key="$1" value="$2"
  grep -v "^${key}=" "$CREDS_FILE" > "${CREDS_FILE}.tmp" 2>/dev/null || true
  mv "${CREDS_FILE}.tmp" "$CREDS_FILE"
  echo "${key}=${value}" >> "$CREDS_FILE"
}
