#!/bin/sh
set -eu

usage() {
  echo "usage: $0 playback|capture CARD DEVICE SECONDS" >&2
  exit 2
}

[ "$#" -eq 4 ] || usage
direction=$1
card=$2
device=$3
seconds=$4

case "$direction" in
  playback|capture) ;;
  *) usage ;;
esac

marker=p
if [ "$direction" = capture ]; then
  marker=c
fi
status="/proc/asound/card${card}/pcm${device}${marker}/sub0/status"

echo "== boot $(cat /proc/sys/kernel/random/boot_id)"
echo "== device hw:${card},${device} direction=$direction seconds=$seconds"
echo "== status $status"

if [ "$direction" = playback ]; then
  timeout "$seconds" speaker-test -D "hw:${card},${device}" -t sine -f 440 -l 0 >/dev/null 2>&1 &
else
  arecord -D "hw:${card},${device}" -f S16_LE -r 48000 -c 2 -d "$seconds" /dev/null >/dev/null 2>&1 &
fi
probe_pid=$!

sample=0
while kill -0 "$probe_pid" 2>/dev/null; do
  echo "-- sample $sample $(date -Is)"
  if [ -f "$status" ]; then
    cat "$status"
  else
    echo "status unavailable"
  fi
  sample=$((sample + 1))
  sleep 0.1
done
wait "$probe_pid" || true

echo "-- final $(date -Is)"
if [ -f "$status" ]; then
  cat "$status"
else
  echo "status unavailable"
fi
