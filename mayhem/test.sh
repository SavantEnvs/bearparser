#!/usr/bin/env bash
#
# mayhem/test.sh — run upstream's own functional tests (the hasherezade/bearparser_tests golden-output
# cases that upstream's test.sh / tests_list.txt drive; the redistributable subset is committed under
# mayhem/testdata). Each case feeds a bearcommander command script to the binary built by
# mayhem/build.sh and diffs its stdout against the expected output. Emits CTRF.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
SRC="${SRC:-/mayhem}"
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

BCMD="$SRC/mayhem/build-test/commander/bearcommander"
DATA="$SRC/mayhem/testdata"
if [ ! -x "$BCMD" ]; then
  echo "bearcommander not built at $BCMD — run mayhem/build.sh first" >&2
  emit_ctrf "bearcommander-golden" 0 1 0
  exit 1
fi

tmp="$(mktemp -d "${TMPDIR:-/tmp}/bp-test.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
passed=0; failed=0
while read -r case cmd; do
  [ -n "$case" ] && [ -n "$cmd" ] || continue
  exe="$DATA/$case.dll"; [ -f "$exe" ] || exe="$DATA/$case.exe"
  out="$tmp/$(echo "$case" | tr / _)_$cmd.txt"
  # like upstream's test1.sh, only the output is compared (bearcommander's exit code is not)
  [ -f "$exe" ] && "$BCMD" "$exe" < "$DATA/$case/${cmd}_in.txt" > "$out" 2>/dev/null
  if [ -s "$out" ] && diff -q "$DATA/$case/${cmd}_out.txt" "$out" >/dev/null; then
    echo "PASS $case $cmd"; passed=$((passed+1))
  else
    echo "FAIL $case $cmd"; diff "$DATA/$case/${cmd}_out.txt" "$out" 2>&1 | head -20
    failed=$((failed+1))
  fi
done < "$DATA/tests_list.txt"

emit_ctrf "bearcommander-golden" "$passed" "$failed" 0
