#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# 1) Sanitized SOCI (core + sqlite3 backend, static). System SQLite3/fmt come from apt (Dockerfile),
#    so the 3rdparty/ submodules are not needed. build-fuzz/ and build-tests/ match upstream's
#    gitignored `/*build*`, so `git clean -ffdX` removes them.
# SanCov on the library and harness objects, unconditionally (also with an empty SANITIZER_FLAGS):
# $SANITIZER_FLAGS has no coverage flags and $LIB_FUZZING_ENGINE only instruments at link.
COV_FLAGS="-fsanitize=fuzzer-no-link"
COMMON_CMAKE=(-DSOCI_SHARED=OFF -DSOCI_INSTALL=OFF -DWITH_BOOST=OFF -DSOCI_LTO=OFF
  -DSOCI_SQLITE3=ON -DSOCI_SQLITE3_BUILTIN=OFF -DSOCI_FMT_BUILTIN=OFF
  -DSOCI_EMPTY=OFF -DSOCI_POSTGRESQL=OFF -DSOCI_MYSQL=OFF -DSOCI_ODBC=OFF -DSOCI_ORACLE=OFF
  -DSOCI_DB2=OFF -DSOCI_FIREBIRD=OFF)
cmake -S . -B build-fuzz "${COMMON_CMAKE[@]}" -DSOCI_TESTS=OFF -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_FLAGS="$SANITIZER_FLAGS $COV_FLAGS $DEBUG_FLAGS" \
  -DCMAKE_CXX_FLAGS="$SANITIZER_FLAGS $COV_FLAGS $DEBUG_FLAGS" \
  -DCMAKE_C_FLAGS_DEBUG="-O1" -DCMAKE_CXX_FLAGS_DEBUG="-O1"
cmake --build build-fuzz -j"$MAYHEM_JOBS"

SOCI_LIBS=("$(find build-fuzz -name 'libsoci_sqlite3*.a' | head -1)" "$(find build-fuzz -name 'libsoci_core*.a' | head -1)")
INC=(-I"$SRC/include" -I"$SRC/build-fuzz/include")
LINK=(-lsqlite3 -lfmt -lpthread -ldl -lm)

# 2) Harnesses: libFuzzer binary + standalone reproducer each, both with lsan_off.
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o build-fuzz/lsan_off.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o build-fuzz/standalone_main.o
for h in fuzz_rowset fuzz_into fuzz_connstr fuzz_unicode fuzz_simple; do
  $CXX $SANITIZER_FLAGS $COV_FLAGS $DEBUG_FLAGS -std=c++17 "${INC[@]}" -c "$SRC/mayhem/harnesses/$h.cpp" -o "build-fuzz/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "build-fuzz/$h.o" build-fuzz/lsan_off.o \
    "${SOCI_LIBS[@]}" "${LINK[@]}" -o "/mayhem/$h"
  $CXX $SANITIZER_FLAGS $COV_FLAGS $DEBUG_FLAGS "build-fuzz/$h.o" build-fuzz/standalone_main.o build-fuzz/lsan_off.o \
    "${SOCI_LIBS[@]}" "${LINK[@]}" -o "/mayhem/$h-standalone"
done

# 3) Upstream's Catch test suites that need no server, NORMAL flags: the sqlite3 backend on :memory:
#    and the Empty backend ("dummy"), both with the common tests. Boost and the Empty backend are on
#    for this build only (upstream CI's default WITH_BOOST=ON, plus its `backend: Empty` jobs); the
#    fuzz build above keeps them off. Later -D values override the COMMON_CMAKE ones.
cmake -S . -B build-tests "${COMMON_CMAKE[@]}" -DSOCI_EMPTY=ON -DWITH_BOOST=ON \
  -DSOCI_TESTS=ON -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build build-tests -j"$MAYHEM_JOBS" --target soci_sqlite3_test --target soci_empty_test
