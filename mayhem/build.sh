#!/usr/bin/env bash
#
# mayhem/build.sh — build bearparser's fuzz harnesses and the functional-test binary.
# Runs inside the commit image as `mayhem` in /mayhem; CC/CXX/SANITIZER_FLAGS/LIB_FUZZING_ENGINE/
# DEBUG_FLAGS/STANDALONE_FUZZ_MAIN come from the base image ENV. Idempotent and offline: the only
# dependency is Qt5 Core from apt (qtbase5-dev, installed in mayhem/Dockerfile).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export CC CXX

# bearparser reads PE fields straight out of the file buffer through casted pointers
# (e.g. AbstractByteBuffer.cpp _getNumValue), which is a misaligned load on almost every real PE
# and benign on x86. Likewise RichHdrWrapper.cpp rol32() shifts a DWORD by 32 when i%32 == 0, i.e.
# on every PE that has a Rich header, and ResourceDirWrapper.cpp casts any 32-bit resource id from
# the file to the pe::resource_type enum. These three checks (`alignment`, `shift-exponent`, `enum`)
# fire on seeds or within seconds on benign patterns, so only they are relaxed; ASan and every other
# UBSan check (null, bounds, overflow, vptr, ...) stay on and halting.
SAN="$SANITIZER_FLAGS"
[ -z "$SAN" ] || SAN="$SAN -fno-sanitize=alignment,shift-exponent,enum"

SRC="${SRC:-/mayhem}"
cd "$SRC"

# 1) The parser library (libbearparser.a), instrumented with the sanitizers + DWARF-3.
cmake -S . -B mayhem/build-fuzz -DUSE_QT5=ON -DCMD_BUILD_TESTING=OFF \
    -DCMAKE_BUILD_TYPE=None \
    -DCMAKE_CXX_FLAGS="-O1 $SAN -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
cmake --build mayhem/build-fuzz -j"$MAYHEM_JOBS" --target bearparser

# 2) The harnesses: libFuzzer binary + standalone reproducer each.
QT_CFLAGS="$(pkg-config --cflags Qt5Core)"
QT_LIBS="$(pkg-config --libs Qt5Core)"
HFLAGS="-O1 $SAN $DEBUG_FLAGS -fPIC -I$SRC/parser/include $QT_CFLAGS"
LIB="$SRC/mayhem/build-fuzz/parser/libbearparser.a"
OBJ="$SRC/mayhem/build-fuzz/mayhem-objs"
mkdir -p "$OBJ"
$CXX $SAN $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OBJ/lsan_off.o"
$CC $SAN $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"
for h in fuzz_pe fuzz_pe_edit; do
    # shellcheck disable=SC2086
    $CXX $HFLAGS $LIB_FUZZING_ENGINE "$SRC/mayhem/harnesses/$h.cpp" "$OBJ/lsan_off.o" \
        "$LIB" $QT_LIBS -o "$SRC/$h"
    # shellcheck disable=SC2086
    $CXX $HFLAGS "$SRC/mayhem/harnesses/$h.cpp" "$OBJ/standalone_main.o" "$OBJ/lsan_off.o" \
        "$LIB" $QT_LIBS -o "$SRC/$h-standalone"
done

# 3) bearcommander with the project's normal flags, for mayhem/test.sh (upstream's own
#    bearparser_tests golden-output cases, a subset committed under mayhem/testdata).
cmake -S . -B mayhem/build-test -DUSE_QT5=ON -DCMD_BUILD_TESTING=OFF \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS" -DCMAKE_EXE_LINKER_FLAGS="$COVERAGE_FLAGS"
cmake --build mayhem/build-test -j"$MAYHEM_JOBS" --target bearcommander
