#!/bin/sh
# Managed by Segmentra. segmentra-bounded.sh <seconds> <command> [args...]
# Runs the command with a time limit ON THE HOST, so an apply that hangs is over before the unattended revert fires
# (the SSH executor does the same: remoteTimeoutWrap in packages/executor/src/run-ssh.ts). Exit 124 = stopped by the
# limit. The whole process group is stopped; without setsid the host's `timeout` is used, without both there is no limit.
secs=$1; shift
if command -v setsid >/dev/null 2>&1; then
  gkill() { kill -s "$1" -- "-$2" 2>/dev/null || kill -s "$1" "-$2" 2>/dev/null; }
  flag=$(mktemp 2>/dev/null) || flag=
  setsid "$@" &
  pid=$!
  (
    i=0
    while [ "$i" -lt "$secs" ]; do sleep 1; kill -0 "$pid" 2>/dev/null || exit 0; i=$((i + 1)); done
    if [ -n "$flag" ]; then echo fired > "$flag"; fi
    gkill TERM "$pid" || kill -s TERM "$pid" 2>/dev/null
    for j in 1 2 3 4 5; do sleep 1; gkill 0 "$pid" || exit 0; done
    gkill KILL "$pid"
  ) </dev/null >/dev/null 2>&1 &
  wd=$!
  wait "$pid"; rc=$?
  wait "$wd"
  if [ -n "$flag" ]; then if [ -s "$flag" ]; then rc=124; fi; rm -f "$flag"
  else case "$rc" in 137|143) rc=124 ;; esac; fi
elif command -v timeout >/dev/null 2>&1 && timeout 1 true >/dev/null 2>&1; then
  if timeout -k 1 1 true >/dev/null 2>&1; then timeout -k 5 "$secs" "$@"; rc=$?
  else timeout "$secs" "$@"; rc=$?; fi
  case "$rc" in 124|137|143) rc=124 ;; esac
else
  "$@"; rc=$?
fi
if [ "$rc" = 124 ]; then echo "segmentra: the command did not finish within $secs s on the host and was stopped" >&2; fi
exit "$rc"
