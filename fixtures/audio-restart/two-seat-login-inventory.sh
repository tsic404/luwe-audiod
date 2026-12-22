#!/bin/sh
set -eu

echo "== boot $(cat /proc/sys/kernel/random/boot_id)"

echo "== seats"
loginctl list-seats --no-legend

echo "== sessions"
loginctl list-sessions --no-legend
for session in $(loginctl list-sessions --no-legend | awk '{print $1}'); do
  echo "== session $session"
  loginctl show-session "$session" \
    -p Id -p User -p Name -p Seat -p Type -p State -p Active -p Remote
done

echo "== DRM connectors"
for status in /sys/class/drm/card*-*/status; do
  [ -f "$status" ] || continue
  echo "$status: $(cat "$status")"
done

echo "== ALSA cards"
if [ -f /proc/asound/cards ]; then
  cat /proc/asound/cards
else
  echo "no /proc/asound/cards"
fi
