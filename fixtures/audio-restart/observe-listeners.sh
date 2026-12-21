#!/bin/sh
set -eu

echo "== /proc/net/unix managed paths"
awk 'NR == 1 || /\/run\/luwe-audiod\/|\/run\/luwe-audio\/|\/run\/luwe\/audio-supervisor\/control\.sock/' /proc/net/unix

managed=$(awk 'NR > 1 && /\/run\/luwe-audiod\/|\/run\/luwe-audio\/|\/run\/luwe\/audio-supervisor\/control\.sock/ { print $7 }' /proc/net/unix | sort -u)
managed=" $(printf '%s\n' "$managed" | tr '\n' ' ') "

echo "== socket descriptors for managed inodes or held by luwe-audio.slice processes"
for pid_dir in /proc/[0-9]*; do
  [ -d "$pid_dir/fd" ] || continue
  in_slice=0
  if [ -r "$pid_dir/cgroup" ] && grep -q 'luwe-audio\.slice' "$pid_dir/cgroup" 2>/dev/null; then
    in_slice=1
  fi
  for fd in "$pid_dir"/fd/*; do
    [ -e "$fd" ] || continue
    target=$(readlink "$fd" 2>/dev/null || true)
    case "$target" in
      socket:\[*\])
        inode=${target#socket:[}
        inode=${inode%]}
        if [ "$in_slice" -eq 1 ]; then
          echo "${pid_dir#/proc/} $fd -> $target"
        else
          case "$managed" in
            *" $inode "*) echo "${pid_dir#/proc/} $fd -> $target" ;;
          esac
        fi
        ;;
    esac
  done
done
