#!/bin/sh
# On Linux: every measurement GATE0.md reports, with the machine it ran on.
#   bench/run.sh <build folder>
out=$1
say() { printf '\n%s\n' "$*"; }
uname -srm; lscpu | grep -E 'Model name|^CPU\(s\)|Thread|MHz'; uptime
say "functions, processes free to move"; for i in 1 2 3; do "$out/rtt" 20 100000; done
say "functions, both processes on one processor"; for i in 1 2 3; do taskset -c 1 "$out/rtt" 20 50000; taskset -c 1 "$out/futex" 20 50000; done
say "functions, on two processors"; taskset -c 1,2 "$out/rtt" 20 100000; taskset -c 1,2 "$out/futex" 20 50000
say "functions, the peer asleep before each call"; "$out/rtt" 20 1000 500
if [ -x "$out/rtt-raw" ]; then
  say "raw traps, as the layer sets them up (rewritten, with the filter behind)"; for i in 1 2 3; do "$out/rtt-raw" 20 100000; done
  say "raw traps, both processes on one processor"; taskset -c 1 "$out/rtt-raw" 20 50000
  say "raw traps, rewritten, no filter"; GW_RAW=rewrite "$out/rtt-raw" 20 100000
  say "raw traps, filter only"; GW_RAW=trap "$out/rtt-raw" 20 50000
  for m in "" rewrite trap; do say "one raw call, GW_RAW=$m"; GW_RAW=$m "$out/raw-cost" 20 100000; done
fi
say "functions, with every processor busy"
n=$(nproc); i=0; pids=
while [ $i -lt "$n" ]; do ( while :; do :; done ) & pids="$pids $!"; i=$((i + 1)); done
"$out/rtt" 20 5000
kill $pids
