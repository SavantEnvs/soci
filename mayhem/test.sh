#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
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

# Upstream's Catch suites that need no server, built by build.sh with normal flags. Both link the
# backend-independent common tests (connection parameters, unicode, rowset, dynamic rows, LOBs...):
#   soci_sqlite3_test ":memory:"  — sqlite3 backend on an in-memory database
#   soci_empty_test   "dummy"     — Empty backend (upstream's connection string), incl. its own
#                                   "Dummy test" and "Close errors" cases
# Counts from both are summed into one CTRF report. A missing binary, or one that prints no Catch
# summary (e.g. it did nothing), is a failure.
total_passed=0; total_failed=0

# run_catch <name> <connstr>: runs the suite, adds its Catch counts to total_passed/total_failed.
run_catch() {
  local name="$1" connstr="$2" bin log tmpd rc line passed failed total
  bin="$SRC/build-tests/bin/$name"
  [ -x "$bin" ] || bin="$(find "$SRC/build-tests" -type f -name "$name" -perm -u+x | head -1)"
  if [ -z "$bin" ] || [ ! -x "$bin" ]; then
    echo "$name not found — mayhem/build.sh must build it" >&2
    total_failed=$(( total_failed + 1 ))
    return
  fi
  log="$(mktemp)"; tmpd="$(mktemp -d)"
  ( cd "$tmpd" && "$bin" "$connstr" ) >"$log" 2>&1
  rc=$?
  echo "=== $name $connstr (rc=$rc)"
  tail -n 30 "$log"
  rm -rf "$tmpd"
  # Catch's summary: "All tests passed (A assertions in N test cases)" or
  # "test cases: N | P passed | F failed".
  if line=$(grep -E '^All tests passed \([0-9]+ assertions? in [0-9]+ test cases?\)' "$log" | tail -1) && [ -n "$line" ]; then
    total=$(sed -E 's/.* in ([0-9]+) test case.*/\1/' <<<"$line")
    passed=$total; failed=0
    [ "$rc" -eq 0 ] || failed=1
  elif line=$(grep -E '^test cases: *[0-9]+' "$log" | tail -1) && [ -n "$line" ]; then
    passed=$(grep -oE '[0-9]+ passed' <<<"$line" | grep -oE '[0-9]+' || echo 0)
    failed=$(grep -oE '[0-9]+ failed' <<<"$line" | grep -oE '[0-9]+' || echo 0)
    [ "$failed" -gt 0 ] || failed=1
  else
    echo "no Catch summary in the $name output (rc=$rc)" >&2
    passed=0; failed=1
  fi
  rm -f "$log"
  total_passed=$(( total_passed + passed )); total_failed=$(( total_failed + failed ))
}

run_catch soci_sqlite3_test ":memory:"
run_catch soci_empty_test "dummy"
emit_ctrf "catch" "$total_passed" "$total_failed" 0
