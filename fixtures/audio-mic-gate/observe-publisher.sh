#!/usr/bin/env bash
set -euo pipefail

# Read-only readback of the protected publisher records, unit instance and
# socket directory/socket modes. Pass the deployment config path as the first
# argument on non-default installs.

CONFIG_PATH="${1:-/etc/luwe/audio-mic-gate.json}"

echo "deployment config:"
if [ -e "$CONFIG_PATH" ]; then
  stat -c '  path=%n owner=%U(%u) group=%G(%g) mode=%a size=%s' "$CONFIG_PATH"
  sha256sum "$CONFIG_PATH" | sed 's/^/  sha256: /'
else
  echo "  $CONFIG_PATH is missing"
  exit 1
fi

readarray -t CONFIG_FIELDS < <(python3 - "$CONFIG_PATH" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    config = json.load(handle)

print(config["authority"]["unit"])
print(config["socket"]["path"])
print(config["socket"]["group"])
print(config["publisher"]["uid"])
print(config["consumer"]["unit"])
print(config["consumer"]["uid"])
print(config["max_age_ns"])
print(config["refresh_ns"])
print(config["grants_path"])
print(len(config["sources"]))
print(sum(1 for source in config["sources"] if source["gates"] != [{"kind": "none"}]))
PY
)

AUTHORITY_UNIT="${CONFIG_FIELDS[0]}"
SOCKET_PATH="${CONFIG_FIELDS[1]}"
SOCKET_GROUP="${CONFIG_FIELDS[2]}"
PUBLISHER_UID="${CONFIG_FIELDS[3]}"
CONSUMER_UNIT="${CONFIG_FIELDS[4]}"
CONSUMER_UID="${CONFIG_FIELDS[5]}"
MAX_AGE_NS="${CONFIG_FIELDS[6]}"
REFRESH_NS="${CONFIG_FIELDS[7]}"
GRANTS_PATH="${CONFIG_FIELDS[8]}"
SOURCE_COUNT="${CONFIG_FIELDS[9]}"
GATED_SOURCE_COUNT="${CONFIG_FIELDS[10]}"

printf '  authority_unit=%s\n' "$AUTHORITY_UNIT"
printf '  socket_path=%s\n' "$SOCKET_PATH"
printf '  socket_group=%s\n' "$SOCKET_GROUP"
printf '  publisher_uid=%s\n' "$PUBLISHER_UID"
printf '  consumer_unit=%s\n' "$CONSUMER_UNIT"
printf '  consumer_uid=%s\n' "$CONSUMER_UID"
printf '  max_age_ns=%s\n' "$MAX_AGE_NS"
printf '  refresh_ns=%s\n' "$REFRESH_NS"
printf '  grants_path=%s\n' "$GRANTS_PATH"
printf '  source_mappings=%s\n' "$SOURCE_COUNT"
printf '  mappings_with_readable_gate=%s\n' "$GATED_SOURCE_COUNT"

echo
echo "v2 grant catalog copy (grants_path):"
if [ -e "$GRANTS_PATH" ]; then
  stat -c '  path=%n owner=%U(%u) group=%G(%g) mode=%a size=%s' "$GRANTS_PATH"
  sha256sum "$GRANTS_PATH" | sed 's/^/  sha256: /'
  if CATALOG_SUMMARY="$(python3 - "$GRANTS_PATH" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    snapshot = json.load(handle)

print(
    f"group_generation={snapshot['group_generation']} "
    f"graph_revision={snapshot['graph_revision']} revision={snapshot['revision']} "
    f"cards={len(snapshot['cards'])} endpoints={len(snapshot['endpoints'])}"
)
for index, card in enumerate(snapshot["cards"]):
    print(
        f"card[{index}]={card['card_ref']['id']}/{card['card_ref']['generation']} "
        f"grant={card['grant']} graph_instance={card['graph_card']['instance']}"
    )
for index, endpoint in enumerate(snapshot["endpoints"]):
    print(
        f"endpoint[{index}]={endpoint['endpoint_ref']['id']}/{endpoint['endpoint_ref']['generation']} "
        f"kind={endpoint['kind']} source={endpoint['source']}"
    )
PY
)"; then
    printf '%s\n' "$CATALOG_SUMMARY" | sed 's/^/  /'
  else
    echo "  $GRANTS_PATH is not a valid v2 catalog (fail-closed; v1 is never accepted)"
  fi
else
  echo "  $GRANTS_PATH is missing (fail-closed until the authority registers a current catalog)"
fi

echo
echo "authority unit instance:"
if command -v systemctl >/dev/null 2>&1; then
  systemctl show -p InvocationID -p MainPID -p ActiveState -p User -p ControlGroup -- "$AUTHORITY_UNIT" \
    | sed 's/^/  /'
else
  echo "  systemctl is unavailable"
fi

echo
echo "protected socket and directory:"
SOCKET_DIR="${SOCKET_PATH%/*}"
if [ -d "$SOCKET_DIR" ]; then
  stat -c '  dir=%n owner=%U(%u) group=%G(%g) mode=%a expected=0710' "$SOCKET_DIR"
else
  echo "  $SOCKET_DIR is missing"
fi
if [ -e "$SOCKET_PATH" ]; then
  stat -c '  socket=%n type=%F owner=%U(%u) group=%G(%g) mode=%a expected=0660' "$SOCKET_PATH"
else
  echo "  $SOCKET_PATH is missing"
fi
if [ -r /proc/net/unix ]; then
  grep -F -- "$SOCKET_PATH" /proc/net/unix | sed 's/^/  /' || echo "  (not listed in /proc/net/unix)"
fi

echo
echo "consumer unit instance:"
if command -v systemctl >/dev/null 2>&1; then
  systemctl show -p InvocationID -p MainPID -p ActiveState -p User -p ControlGroup -- "$CONSUMER_UNIT" \
    | sed 's/^/  /'
fi
