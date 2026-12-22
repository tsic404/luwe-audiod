#!/bin/sh
set -eu

root=${1:-/sys/fs/cgroup/luwe.slice/luwe-audio.slice}
if [ ! -d "$root" ]; then
  echo "missing cgroup $root" >&2
  exit 1
fi

find "$root" -type f \( -name cgroup.events -o -name cgroup.procs \) | sort | while IFS= read -r file; do
  echo "== $file"
  cat "$file"
done
