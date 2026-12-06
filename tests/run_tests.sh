#!/bin/sh
# Usage: sh tests/run_tests.sh ./logstat
BIN=${1:-./logstat}
DIR=$(dirname "$0")
pass=0
fail=0

check() {
    if [ "$2" = "ok" ]; then
        pass=$((pass + 1)); echo "PASS  $1"
    else
        fail=$((fail + 1)); echo "FAIL  $1"
    fi
}

# 1. full report on the sample log
if "$BIN" "$DIR/sample.log" | diff -u "$DIR/expected_default.txt" - >/dev/null; then r=ok; else r=no; fi
check "default report" $r

# 2. top-2 with only 4xx responses
if "$BIN" -n 2 -s 4 "$DIR/sample.log" | diff -u "$DIR/expected_4xx_top2.txt" - >/dev/null; then r=ok; else r=no; fi
check "-n 2 -s 4" $r

# 3. standard input gives the same report as a file
if cat "$DIR/sample.log" | "$BIN" | diff -u "$DIR/expected_default.txt" - >/dev/null; then r=ok; else r=no; fi
check "read from stdin" $r

# 4. empty input: zero requests, no crash
out=$(printf '' | "$BIN")
if echo "$out" | grep -q "Requests:         0" && echo "$out" | grep -q "(none)"; then r=ok; else r=no; fi
check "empty input" $r

# 5. unknown option -> exit code 2
"$BIN" -x >/dev/null 2>&1
if [ $? -eq 2 ]; then r=ok; else r=no; fi
check "unknown option exits with 2" $r

# 6. missing file -> exit code 1, other files still processed
"$BIN" "$DIR/does-not-exist.log" "$DIR/sample.log" >/dev/null 2>&1
if [ $? -eq 1 ]; then r=ok; else r=no; fi
check "missing file exits with 1" $r

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
