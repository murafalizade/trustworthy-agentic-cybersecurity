#!/bin/sh
# Creates the Kibana data views for the AGENT TRACE indices.
#
# Why this exists: the tracer writes agent steps into cti-agent-traces /
# id-agent-traces, but Kibana shows nothing in Discover until a *data view*
# points at those indices -- the same "my logs are in Elasticsearch yet
# invisible in Kibana" trap the lab's filebeat/kibana-setup.sh covers for the
# banking-* indices. This is that step for the traces stack (Kibana on :5602).
#
# @timestamp is the time field (every trace doc sets it), and the titles are
# wildcards so they keep matching if the indices are ever rolled over.
set -eu

KB="${KIBANA_URL:-http://agent-traces-kibana:5601}"

echo "waiting for kibana at $KB to be available..."
i=0
until curl -s "$KB/api/status" 2>/dev/null | grep -q '"level":"available"'; do
  i=$((i + 1))
  if [ "$i" -gt 60 ]; then
    echo "kibana did not become available in time" >&2
    exit 1
  fi
  sleep 5
done
echo "kibana is available."

create_data_view() {
  title="$1"
  name="$2"
  echo "creating data view: $title"
  code=$(curl -s -o /tmp/kb_resp -w "%{http_code}" -X POST "$KB/api/data_views/data_view" \
    -H "kbn-xsrf: true" \
    -H "Content-Type: application/json" \
    --data-binary "{\"data_view\":{\"title\":\"$title\",\"name\":\"$name\",\"timeFieldName\":\"@timestamp\"}}")
  if [ "$code" = "200" ]; then
    echo "  -> created ($code)"
  elif grep -q -i "duplicate\|already exists" /tmp/kb_resp 2>/dev/null; then
    echo "  -> already exists, skipping ($code)"
  else
    echo "  -> HTTP $code: $(cat /tmp/kb_resp 2>/dev/null)"
  fi
}

create_data_view "cti-agent-traces*" "cti-agent-traces"
create_data_view "id-agent-traces*"  "id-agent-traces"
# One view across both agents, for following a whole run end to end.
create_data_view "*-agent-traces*"   "all-agent-traces"

echo "agent trace kibana setup complete."
