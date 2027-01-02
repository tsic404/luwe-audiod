#!/usr/bin/env bash
set -euo pipefail

# Read-only inventory of hardware/firmware interfaces that could expose a
# physical microphone gate. Run as the authorized maintainer on the target host.

echo "host:"
printf '  kernel: %s\n' "$(uname -srmo)"
for attribute in /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name /sys/class/dmi/id/bios_version; do
  if [ -r "$attribute" ]; then
    printf '  %s: %s\n' "$(basename "$attribute")" "$(tr -d '\n' < "$attribute")"
  fi
done
if [ -r /proc/sys/kernel/random/boot_id ]; then
  printf '  boot_id: %s\n' "$(tr -d '\n' < /proc/sys/kernel/random/boot_id)"
fi

echo
echo "alsa cards:"
if [ -r /proc/asound/cards ]; then
  sed 's/^/  /' /proc/asound/cards
else
  echo "  (none)"
fi

echo
echo "HDA codec GPIO state:"
found_codec=0
for codec in /proc/asound/card*/codec*; do
  [ -r "$codec" ] || continue
  found_codec=1
  printf '  %s: ' "$codec"
  grep -m1 '^GPIO:' "$codec" || echo "(no GPIO line)"
done
if [ "$found_codec" -eq 0 ]; then
  echo "  (none)"
fi

echo
echo "microphone-mute or privacy LEDs:"
if [ -d /sys/class/leds ]; then
  found_led=0
  for led in /sys/class/leds/*; do
    [ -e "$led" ] || continue
    name="$(basename "$led")"
    case "$name" in
      *mic*|*Mic*|*mute*|*Mute*|*privacy*|*Privacy*)
        printf '  %s\n' "$name"
        found_led=1
        ;;
    esac
  done
  if [ "$found_led" -eq 0 ]; then
    echo "  (none)"
  fi
else
  echo "  (no /sys/class/leds)"
fi

echo
echo "microphone, mute or switch input devices:"
found_input=0
for input in /sys/class/input/input*; do
  [ -r "$input/name" ] || continue
  name="$(tr -d '\n' < "$input/name")"
  case "$name" in
    *Mic*|*mic*|*Mute*|*mute*|*Privacy*|*privacy*|*Switch*|*switch*)
      printf '  %s: %s\n' "$(basename "$input")" "$name"
      found_input=1
      ;;
  esac
done
if [ "$found_input" -eq 0 ]; then
  echo "  (none)"
fi

echo
echo "WMI or ACPI privacy-switch and LED candidates:"
found_firmware=0
for device in /sys/bus/wmi/devices/* /sys/bus/acpi/devices/*; do
  [ -e "$device" ] || continue
  name="$(basename "$device")"
  case "$name" in
    *MIC*|*microphone*|*MUTE*|*mute*|*PRIVACY*|*privacy*|*LED*|*led*|*PNP0C14*|*INT33D5*|*INT33D6*)
      printf '  %s\n' "$device"
      found_firmware=1
      ;;
  esac
done
if [ "$found_firmware" -eq 0 ]; then
  echo "  (none)"
fi

echo
echo "readable sysfs hardware gate candidates:"
found_candidate=0
while IFS= read -r candidate; do
  [ -n "$candidate" ] || continue
  case "$candidate" in
    /sys/devices/virtual/*|*/sound/*) continue ;;
  esac
  printf '  %s\n' "$candidate"
  found_candidate=1
done < <(find /sys/devices -maxdepth 8 \( -iname '*mic*mute*' -o -iname '*mic_mute*' -o -iname '*micmute*' -o -iname '*privacy*switch*' \) -print 2>/dev/null | head -20 || true)
if [ "$found_candidate" -eq 0 ]; then
  echo "  (none)"
fi

echo
echo "note: ALSA mixer controls, PipeWire node state, jack-presence input events,"
echo "device online state and default configuration are not physical gate proofs."
