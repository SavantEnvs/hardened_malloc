#!/usr/bin/env bash
#
# mayhem/build.sh — build hardened_malloc's fuzz harnesses and its own test suite.
#
# hardened_malloc is a malloc replacement: its only input surface is the allocator API. The harnesses
# compile the library sources directly with -DH_MALLOC_PREFIX, so the API is exported as h_malloc,
# h_free, ... next to (not instead of) the libc/ASan allocator. The compile-time configuration selects
# different allocator code, so the same harness is built against three configurations, each taken from
# upstream's own config/*.mk through upstream's Makefile (no copied -D lists):
#   fuzz_alloc        config/default.mk
#   fuzz_alloc_small  config/default.mk with CONFIG_LARGE_SIZE_CLASSES=false CONFIG_EXTENDED_SIZE_CLASSES=false
#   fuzz_alloc_light  config/light.mk
#   fuzz_new          config/default.mk + new.cc (the C++ operator new/delete family)
# CONFIG_STATS=true in all of them so h_malloc_info/h_mallinfo2 do real work.
#
# fuzz_new links new.cc, which defines the GLOBAL operator new/delete; ASan's runtime defines them too,
# so that target is built with SANITIZER_FLAGS minus ASan (UBSan stays on and halting).
#
# The test suite (upstream `make test`: libhardened_malloc.so + test/ programs, run by test/test_smc.py)
# is built with upstream's normal flags, minus -march=native (the image runs on other hosts) and -Werror
# (a newer compiler warning must not break the oracle build).
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

LIB_SOURCES="chacha.c h_malloc.c memory.c pages.c random.c util.c"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# The preprocessor flags upstream's Makefile derives from a config (it maps every CONFIG_* to its -D).
config_cppflags() {
  printf 'print-cppflags:\n\t@echo $(CPPFLAGS)\n' > "$TMP/print.mk"
  env -u CPPFLAGS make --no-print-directory -s -f Makefile -f "$TMP/print.mk" "$@" print-cppflags
}

# Sanitizer flags without ASan (for the target that replaces the global operator new/delete).
NO_ASAN_FLAGS="$(echo "$SANITIZER_FLAGS" | sed -E 's/address,//; s/,address//; s/-fsanitize=address( |$)//')"

LSAN_OFF_O="$TMP/lsan_off.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$LSAN_OFF_O"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$TMP/standalone_asan.o"
$CC $NO_ASAN_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$TMP/standalone_noasan.o"

# compile <outdir> <flags...> -- <sources...>: one object per source in <outdir>, paths on stdout.
compile() {
  local out="$1"; shift
  local flags=()
  while [ "$1" != "--" ]; do flags+=("$1"); shift; done
  shift
  mkdir -p "$out"
  for src in "$@"; do
    local o="$out/$(basename "$src").o"
    case "$src" in
      *.cc) $CXX -std=c++17 -fsized-deallocation -faligned-allocation "${flags[@]}" -c "$src" -o "$o" >&2 ;;
      *) $CC -std=c23 "${flags[@]}" -c "$src" -o "$o" >&2 ;;
    esac
    echo "$o"
  done
}

# build_target <name> <sanitizer flags> <standalone driver .o> <extra sources> -- <make args...>
# The fuzzer links objects built with -fsanitize=fuzzer-no-link (coverage on the library, not just the
# harness); the standalone reproducer links a second object set without it, so it needs no fuzzer or
# sanitizer runtime when SANITIZER_FLAGS is empty.
build_target() {
  local name="$1" san="$2" driver="$3" extra="$4"; shift 5
  local cpp; cpp="$(config_cppflags "$@" CONFIG_STATS=true) -DH_MALLOC_PREFIX"
  local fuzz_objs std_objs lsan=()
  [[ "$san" == *address* ]] && lsan=("$LSAN_OFF_O")
  # shellcheck disable=SC2086
  fuzz_objs=$(compile "$TMP/$name/fuzz" $cpp $san $DEBUG_FLAGS -fsanitize=fuzzer-no-link -- $LIB_SOURCES $extra)
  # shellcheck disable=SC2086
  std_objs=$(compile "$TMP/$name/std" $cpp $san $DEBUG_FLAGS -- $LIB_SOURCES $extra)
  # shellcheck disable=SC2086
  $CXX $san $DEBUG_FLAGS $LIB_FUZZING_ENGINE $fuzz_objs "${lsan[@]}" -lpthread -o "/mayhem/$name"
  # shellcheck disable=SC2086
  $CXX $san $DEBUG_FLAGS "$driver" $std_objs "${lsan[@]}" -lpthread -o "/mayhem/$name-standalone"
}

C_HARNESS=mayhem/harnesses/fuzz_alloc.c
build_target fuzz_alloc "$SANITIZER_FLAGS" "$TMP/standalone_asan.o" "$C_HARNESS" -- VARIANT=default
build_target fuzz_alloc_small "$SANITIZER_FLAGS" "$TMP/standalone_asan.o" "$C_HARNESS" -- \
  VARIANT=default CONFIG_LARGE_SIZE_CLASSES=false CONFIG_EXTENDED_SIZE_CLASSES=false
build_target fuzz_alloc_light "$SANITIZER_FLAGS" "$TMP/standalone_asan.o" "$C_HARNESS" -- VARIANT=light
# fuzz_new: new.cc replaces the global operator new/delete, which ASan also defines: UBSan only.
build_target fuzz_new "$NO_ASAN_FLAGS" "$TMP/standalone_noasan.o" "new.cc mayhem/harnesses/fuzz_new.cc" -- \
  VARIANT=default

# Upstream's test suite with its normal flags (test.sh runs it).
# (COVERAGE_FLAGS goes through the environment: the Makefile appends its own flags to it.)
env -u CPPFLAGS CFLAGS="$COVERAGE_FLAGS" CXXFLAGS="$COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS" \
  make -j"$MAYHEM_JOBS" CONFIG_NATIVE=false CONFIG_WERROR=false
env -u CFLAGS -u CXXFLAGS -u CPPFLAGS -u LDFLAGS make -j"$MAYHEM_JOBS" -C test
