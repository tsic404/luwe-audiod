#!/bin/sh
set -eu

for unit in \
  luwe-audio-supervisor.service \
  luwe-audiod.service \
  luwe-audio-pipewire.service \
  luwe-audio-wireplumber.service \
  luwe-audio-group.target
do
  echo "== $unit"
  systemctl show \
    --property=Id,InvocationID,ActiveState,SubState,MainPID,ControlGroup,Result,NRestarts,ExecMainStartTimestampMonotonic,ActiveEnterTimestampMonotonic \
    --no-pager -- "$unit"
done

echo "== jobs"
systemctl list-jobs --no-legend --no-pager
