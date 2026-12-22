#!/bin/sh
set -eu

record=${1:-/var/lib/luwe/audio-supervisor/deployment.json}
if [ ! -f "$record" ]; then
  echo "record absent: $record" >&2
  exit 1
fi

if command -v jq >/dev/null 2>&1; then
  echo "== boot, supervisor and authenticated request receipts"
  jq '
    . as $record
    | {
        boot,
        supervisor,
        phase,
        requests: [
          .requests[]
          | . as $request
          | {
              request_id,
              op,
              boot,
              supervisor,
              group,
              received_at_ns,
              outcome,
              detail,
              stop: (
                first($record.groups[]
                  | select(.stop.request_id == $request.request_id)
                  | {group, phase, stop, last_evidence}) // null
              ),
              admission: (
                first($record.groups[]
                  | select(.admission.request_id == $request.request_id)
                  | {group, phase, admission, last_evidence}) // null
              )
            }
        ]
      }
  ' "$record"
  echo "== group admissions, stop receipts and evidence"
  jq '.groups[] | {group, phase, admission, stop, last_evidence}' "$record"
else
  cat "$record"
fi
