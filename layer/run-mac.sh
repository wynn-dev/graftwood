#!/bin/sh
# On a Mac: builds each test against the Mac's own headers and records what it prints.
#   run-mac.sh <folder for the output> [test ...]
# One program at a time, each killed after 60 seconds.
cd "$(dirname "$0")" || exit 1
out=$1; shift
mkdir -p "$out" build-mac
status=0
for t in ${@:-ports messages descriptors notices processes threads events signals cpu raw}; do
  cc -O1 -Wall -Wno-deprecated-declarations -Wno-unused-value -o build-mac/$t tests/$t.c || { status=1; continue; }
  perl -e 'alarm 60; exec @ARGV' build-mac/$t > "$out/$t.txt" 2> "$out/$t.err"
  code=$?
  [ $code = 0 ] || { echo "$t: exit code $code"; tail -5 "$out/$t.txt" "$out/$t.err"; status=1; }
  [ -s "$out/$t.err" ] || rm -f "$out/$t.err"
done
rm -rf build-mac
exit $status
