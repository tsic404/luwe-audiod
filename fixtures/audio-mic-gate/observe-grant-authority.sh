#!/usr/bin/env bash
set -euo pipefail

# Read-only readback of the grant authority protected records, unit instances
# and exchange socket modes. Pass the authority deployment config path as the
# first argument on non-default installs.

CONFIG_PATH="${1:-/etc/luwe/audio-grant-authority.json}"

echo "grant authority deployment config:"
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
print(config["authority"]["uid"])
print(config["audiod"]["unit"])
print(config["audiod"]["uid"])
print(config["publisher"]["unit"])
print(config["publisher"]["uid"])
print(config["socket"]["path"])
print(config["socket"]["group"])
print(config["grants_path"])
print(config["device_grants_path"])
PY
)

AUTHORITY_UNIT="${CONFIG_FIELDS[0]}"
AUTHORITY_UID="${CONFIG_FIELDS[1]}"
AUDIOD_UNIT="${CONFIG_FIELDS[2]}"
AUDIOD_UID="${CONFIG_FIELDS[3]}"
PUBLISHER_UNIT="${CONFIG_FIELDS[4]}"
PUBLISHER_UID="${CONFIG_FIELDS[5]}"
SOCKET_PATH="${CONFIG_FIELDS[6]}"
SOCKET_GROUP="${CONFIG_FIELDS[7]}"
CATALOG_PATH="${CONFIG_FIELDS[8]}"
DEVICE_GRANTS_PATH="${CONFIG_FIELDS[9]}"

printf '  authority_unit=%s uid=%s\n' "$AUTHORITY_UNIT" "$AUTHORITY_UID"
printf '  audiod_unit=%s uid=%s\n' "$AUDIOD_UNIT" "$AUDIOD_UID"
printf '  publisher_unit=%s uid=%s\n' "$PUBLISHER_UNIT" "$PUBLISHER_UID"
printf '  socket_path=%s group=%s\n' "$SOCKET_PATH" "$SOCKET_GROUP"
printf '  grants_path=%s\n' "$CATALOG_PATH"
printf '  device_grants_path=%s\n' "$DEVICE_GRANTS_PATH"

echo
echo "managed device grants (device_grants_path):"
if [ -e "$DEVICE_GRANTS_PATH" ]; then
  stat -c '  path=%n owner=%U(%u) group=%G(%g) mode=%a size=%s' "$DEVICE_GRANTS_PATH"
  sha256sum "$DEVICE_GRANTS_PATH" | sed 's/^/  sha256: /'
  if DEVICE_SUMMARY="$(python3 - "$DEVICE_GRANTS_PATH" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    record = json.load(handle)

print(f"version={record['v']} grant_count={len(record['grants'])}")
for index, grant in enumerate(record["grants"]):
    inputs = grant["inputs"]
    print(
        f"grant[{index}]={grant['grant']} device={grant['device_instance']} inputs={len(inputs)}"
    )
    for input_index, item in enumerate(inputs):
        print(
            f"  input[{input_index}]={item['actual_input']} capability={item['capability']} "
            f"source={item['source']}"
        )
PY
)"; then
    printf '%s\n' "$DEVICE_SUMMARY" | sed 's/^/  /'
  else
    echo "  $DEVICE_GRANTS_PATH is invalid or unreadable (fail-closed)"
  fi
else
  echo "  $DEVICE_GRANTS_PATH is missing (fail-closed)"
fi

echo
echo "v2 catalog copy (grants_path):"
if [ -e "$CATALOG_PATH" ]; then
  stat -c '  path=%n owner=%U(%u) group=%G(%g) mode=%a size=%s' "$CATALOG_PATH"
  sha256sum "$CATALOG_PATH" | sed 's/^/  sha256: /'
  if CATALOG_SUMMARY="$(python3 - "$CATALOG_PATH" <<'PY'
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
    upstream = ",".join(
        f"{ref['id']}/{ref['generation']}" for ref in endpoint["upstream_microphones"]
    )
    print(
        f"endpoint[{index}]={endpoint['endpoint_ref']['id']}/{endpoint['endpoint_ref']['generation']} "
        f"kind={endpoint['kind']} source={endpoint['source']} upstream={upstream or '-'}"
    )
PY
)"; then
    printf '%s\n' "$CATALOG_SUMMARY" | sed 's/^/  /'
  else
    echo "  $CATALOG_PATH is invalid or unreadable (fail-closed)"
  fi
else
  echo "  $CATALOG_PATH is missing (fail-closed until a current candidate is registered)"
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
echo "protected exchange socket and directory:"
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
echo "audiod and publisher unit instances:"
if command -v systemctl >/dev/null 2>&1; then
  for unit in "$AUDIOD_UNIT" "$PUBLISHER_UNIT"; do
    echo "  [$unit]"
    systemctl show -p InvocationID -p MainPID -p ActiveState -p User -p ControlGroup -- "$unit" \
      | sed 's/^/    /'
  done
fi
