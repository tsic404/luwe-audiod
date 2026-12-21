#!/bin/sh
set -eu

echo "== ALSA substream status"
for status in /proc/asound/card*/pcm*/sub*/status; do
  [ -f "$status" ] || continue
  echo "== $status"
  cat "$status"
done

echo "== open /dev/snd/pcm* descriptors"
for fd in /proc/[0-9]*/fd/*; do
  [ -e "$fd" ] || continue
  target=$(readlink "$fd" 2>/dev/null || true)
  case "$target" in
    /dev/snd/pcm*) echo "${fd#/proc/} -> $target" ;;
  esac
done
