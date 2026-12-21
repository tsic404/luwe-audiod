#!/bin/sh
set -eu

record=${1:-/var/lib/luwe/audio-supervisor/deployment.json}
launch=${2:-/run/luwe/audio-supervisor/launch/current.json}
evidence_dir=${3:-/run/luwe/audio-supervisor/evidence}

if [ -f "$record" ]; then
  echo "== record $record"
  if command -v jq >/dev/null 2>&1; then
    jq '{
      boot,
      supervisor,
      phase,
      current_group,
      previous_group,
      cold_start,
      record_lost,
      quarantine_reasons,
      last_evidence,
      groups: [.groups[] | {
        group,
        phase,
        previous_group,
        stop,
        admission,
        last_evidence,
        notes
      }]
    }' "$record"
  else
    cat "$record"
  fi
else
  echo "record absent: $record"
fi

echo "== launch record $launch"
if [ -f "$launch" ]; then
  cat "$launch"
else
  echo "launch record absent: $launch"
fi

echo "== evidence files under $evidence_dir"
if [ -d "$evidence_dir" ]; then
  find "$evidence_dir" -type f -name '*.json' | sort
else
  echo "evidence directory absent: $evidence_dir"
fi
