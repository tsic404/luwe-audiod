#!/usr/bin/env bash
set -euo pipefail

# Read-only readback of the protected graph binding record, its directory, the
# registrar/observer configs and the registrar/observer/audiod/authority unit
# instances. Pass the registrar and observer deployment config paths on
# non-default installs.

CONFIG_PATH="${1:-/etc/luwe/audio-graph-registrar.json}"
OBSERVER_CONFIG_PATH="${2:-/etc/luwe/audio-graph-producer.json}"

echo "graph registrar and observer deployment configs:"
for path in "$CONFIG_PATH" "$OBSERVER_CONFIG_PATH"; do
  if [ -e "$path" ]; then
    stat -c '  path=%n owner=%U(%u) group=%G(%g) mode=%a size=%s' "$path"
    sha256sum "$path" | sed 's/^/  sha256: /'
  else
    echo "  $path is missing"
    exit 1
  fi
done

readarray -t CONFIG_FIELDS < <(python3 - "$CONFIG_PATH" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    config = json.load(handle)

print(config["registrar"]["unit"])
print(config["registrar"]["uid"])
print(config["backend"]["unit"])
print(config["backend"]["uid"])
print(config["graph_bindings_path"])
print(config["device_grants_path"])
print(config["observation_max_age_ns"])
print(config["backend_socket"]["path"])
print(config["backend_socket"]["group"])
PY
)

REGISTRAR_UNIT="${CONFIG_FIELDS[0]}"
REGISTRAR_UID="${CONFIG_FIELDS[1]}"
BACKEND_UNIT="${CONFIG_FIELDS[2]}"
BACKEND_UID="${CONFIG_FIELDS[3]}"
GRAPH_BINDINGS_PATH="${CONFIG_FIELDS[4]}"
DEVICE_GRANTS_PATH="${CONFIG_FIELDS[5]}"
OBSERVATION_MAX_AGE_NS="${CONFIG_FIELDS[6]}"
BACKEND_SOCKET_PATH="${CONFIG_FIELDS[7]}"
BACKEND_SOCKET_GROUP="${CONFIG_FIELDS[8]}"

readarray -t OBSERVER_FIELDS < <(python3 - "$OBSERVER_CONFIG_PATH" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    config = json.load(handle)

print(config["producer"]["unit"])
print(config["producer"]["uid"])
print(config["change_gate"]["path"])
print(config["change_gate"]["group"])
print(config["backend_authorization_path"])
print(config["device_grants_path"])
print(config["graph_probe_timeout_ms"])
print(config["backend_socket"]["path"])
PY
)

OBSERVER_UNIT="${OBSERVER_FIELDS[0]}"
OBSERVER_UID="${OBSERVER_FIELDS[1]}"
CHANGE_GATE_PATH="${OBSERVER_FIELDS[2]}"
CHANGE_GATE_GROUP="${OBSERVER_FIELDS[3]}"
BACKEND_AUTHORIZATION_PATH="${OBSERVER_FIELDS[4]}"
OBSERVER_DEVICE_GRANTS_PATH="${OBSERVER_FIELDS[5]}"
PROBE_TIMEOUT_MS="${OBSERVER_FIELDS[6]}"
OBSERVER_BACKEND_SOCKET_PATH="${OBSERVER_FIELDS[7]}"

printf '  registrar_unit=%s uid=%s\n' "$REGISTRAR_UNIT" "$REGISTRAR_UID"
printf '  backend_unit=%s uid=%s\n' "$BACKEND_UNIT" "$BACKEND_UID"
printf '  observer_unit=%s uid=%s\n' "$OBSERVER_UNIT" "$OBSERVER_UID"
printf '  graph_bindings_path=%s\n' "$GRAPH_BINDINGS_PATH"
printf '  device_grants_path=%s\n' "$DEVICE_GRANTS_PATH"
printf '  observation_max_age_ns=%s\n' "$OBSERVATION_MAX_AGE_NS"
printf '  backend_socket=%s group=%s\n' "$BACKEND_SOCKET_PATH" "$BACKEND_SOCKET_GROUP"
printf '  observer_backend_socket=%s\n' "$OBSERVER_BACKEND_SOCKET_PATH"
printf '  change_gate=%s group=%s\n' "$CHANGE_GATE_PATH" "$CHANGE_GATE_GROUP"
printf '  backend_authorization_path=%s\n' "$BACKEND_AUTHORIZATION_PATH"
printf '  observer_device_grants_path=%s\n' "$OBSERVER_DEVICE_GRANTS_PATH"
printf '  graph_probe_timeout_ms=%s\n' "$PROBE_TIMEOUT_MS"

echo
echo "protected graph binding record directory:"
BINDINGS_DIR="${GRAPH_BINDINGS_PATH%/*}"
if [ -d "$BINDINGS_DIR" ]; then
  stat -c '  dir=%n owner=%U(%u) group=%G(%g) mode=%a expected=0750' "$BINDINGS_DIR"
  if [ -L "$BINDINGS_DIR" ]; then
    echo "  $BINDINGS_DIR is a symlink (rejected)"
  fi
else
  echo "  $BINDINGS_DIR is missing (fail-closed)"
fi

echo
echo "protected graph binding record (graph_bindings_path):"
if [ -L "$GRAPH_BINDINGS_PATH" ]; then
  echo "  $GRAPH_BINDINGS_PATH is a symlink (rejected, fail-closed)"
elif [ -e "$GRAPH_BINDINGS_PATH" ]; then
  stat -c '  path=%n owner=%U(%u) group=%G(%g) mode=%a size=%s expected=0640' "$GRAPH_BINDINGS_PATH"
  sha256sum "$GRAPH_BINDINGS_PATH" | sed 's/^/  sha256: /'
  if BINDINGS_SUMMARY="$(python3 - "$GRAPH_BINDINGS_PATH" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    record = json.load(handle)

print(
    f"version={record['v']} group_generation={record['group_generation']} "
    f"registrar_generation={record['registrar_generation']} "
    f"cards={len(record['cards'])} inputs={len(record['inputs'])}"
)
for index, card in enumerate(record["cards"]):
    print(
        f"card[{index}] serial={card['serial']} grant={card['grant']} "
        f"device_instance={card['device_instance']} "
        f"binding_generation={card['binding_generation']}"
    )
for index, item in enumerate(record["inputs"]):
    print(
        f"input[{index}] serial={item['serial']} card_serial={item['card_serial']} "
        f"actual_input={item['actual_input']} "
        f"binding_generation={item['binding_generation']}"
    )
PY
)"; then
    printf '%s\n' "$BINDINGS_SUMMARY" | sed 's/^/  /'
  else
    echo "  $GRAPH_BINDINGS_PATH is invalid or unreadable (fail-closed)"
  fi
else
  echo "  $GRAPH_BINDINGS_PATH is missing (fail-closed)"
fi

echo
echo "managed backend authorization (backend_authorization_path):"
if [ -e "$BACKEND_AUTHORIZATION_PATH" ]; then
  stat -c '  path=%n owner=%U(%u) group=%G(%g) mode=%a size=%s' "$BACKEND_AUTHORIZATION_PATH"
  sha256sum "$BACKEND_AUTHORIZATION_PATH" | sed 's/^/  sha256: /'
  if AUTH_SUMMARY="$(python3 - "$BACKEND_AUTHORIZATION_PATH" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    record = json.load(handle)

for index, entry in enumerate(record.get("entries", [])):
    card_device = entry.get("card_device", {})
    print(
        f"entry[{index}] grant={entry.get('grant')} "
        f"device_instance={entry.get('device_instance')} "
        f"card_node={entry.get('card_node')} "
        f"card_device={card_device.get('major')}:{card_device.get('minor')} "
        f"instance={card_device.get('sysfs_path')}"
    )
    for input_index, item in enumerate(entry.get("inputs", [])):
        node_device = item.get("node_device", {})
        print(
            f"  input[{input_index}] actual_input={item.get('actual_input')} "
            f"node_path={item.get('node_path')} "
            f"node_device={node_device.get('major')}:{node_device.get('minor')} "
            f"instance={node_device.get('sysfs_path')}"
        )
PY
)"; then
    printf '%s\n' "$AUTH_SUMMARY" | sed 's/^/  /'
  else
    echo "  $BACKEND_AUTHORIZATION_PATH is invalid or unreadable (fail-closed)"
  fi
else
  echo "  $BACKEND_AUTHORIZATION_PATH is missing (fail-closed)"
fi

echo
echo "managed device grants (device_grants_path):"
if [ -e "$DEVICE_GRANTS_PATH" ]; then
  stat -c '  path=%n owner=%U(%u) group=%G(%g) mode=%a size=%s' "$DEVICE_GRANTS_PATH"
  sha256sum "$DEVICE_GRANTS_PATH" | sed 's/^/  sha256: /'
else
  echo "  $DEVICE_GRANTS_PATH is missing (fail-closed)"
fi

echo
echo "protected backend channel and change gate paths:"
BACKEND_SOCKET_DIR="${BACKEND_SOCKET_PATH%/*}"
CHANGE_GATE_DIR="${CHANGE_GATE_PATH%/*}"
for dir in "$BACKEND_SOCKET_DIR" "$CHANGE_GATE_DIR"; do
  if [ -d "$dir" ]; then
    stat -c '  dir=%n owner=%U(%u) group=%G(%g) mode=%a' "$dir"
  else
    echo "  $dir is missing (fail-closed)"
  fi
done
for socket in "$BACKEND_SOCKET_PATH" "$CHANGE_GATE_PATH"; do
  if [ -S "$socket" ]; then
    stat -c '  socket=%n owner=%U(%u) group=%G(%g) mode=%a' "$socket"
  else
    echo "  $socket is missing (fail-closed)"
  fi
done

echo
echo "registrar, observer, backend, audiod and authority unit instances:"
if command -v systemctl >/dev/null 2>&1; then
  for unit in "$REGISTRAR_UNIT" "$OBSERVER_UNIT" "$BACKEND_UNIT" "luwe-audiod.service" "luwe-audio-grant-authority.service"; do
    echo "  [$unit]"
    systemctl show -p InvocationID -p MainPID -p ActiveState -p User -p ControlGroup -- "$unit" \
      | sed 's/^/    /'
  done
else
  echo "  systemctl is unavailable"
fi
