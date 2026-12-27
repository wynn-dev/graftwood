#!/bin/sh
# On Linux: runs each test and compares what it prints with what a Mac printed.
#   run-linux.sh <build folder> [test ...]
cd "$(dirname "$0")" || exit 1
out=$1; shift
status=0
for t in "$@"; do
  timeout -s KILL 60 "$out/$t" > "$out/$t.txt" 2> "$out/$t.err"
  code=$?
  if [ $code = 0 ] && diff -u "tests/expected/$t.txt" "$out/$t.txt" > "$out/$t.diff"; then
    echo "same as the Mac: $t ($(grep -c . "$out/$t.txt") lines)"
  else
    echo "DIFFERENT: $t (exit code $code)"
    diff -u "tests/expected/$t.txt" "$out/$t.txt" | head -${LINES_SHOWN:-60}
    head -5 "$out/$t.err"
    status=1
  fi
done
exit $status
