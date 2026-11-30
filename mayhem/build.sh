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

# Kconfig/buildcommands (scripts/, lib/kconfiglib) need python3 from the base image.
OUTROOT="mayhem/out"            # gitignored by upstream's `out` pattern
mkdir -p "$OUTROOT"

# LeakSanitizer off at build time (leaks are not the bug class fuzzed here).
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o "$OUTROOT/lsan_off.o"

# Build the linux-process MCU firmware the way upstream does (test/configs/linuxprocess.config ->
# olddefconfig -> make), with our compiler and flags passed on the make command line (CFLAGS on the
# command line replaces upstream's gcc-only -flto/-fwhole-program flags), then relink every firmware
# object except src/linux/main.o and src/linux/console.o with the mayhem console.
#
# Regenerate the compile-time command/task/constant tables from a list of objects, with upstream's
# scripts/buildcommands.py, exactly as src/Makefile does (objcopy .compile_time_request -> buildcommands).
#   gen_ctr <dir/> <file listing the objects> <mcu outdir/> <cc> <cflags...>
gen_ctr() {
  local x="$1" list="$2" out="$3" cc="$4" o; shift 4
  : > "${x}compile_time_request.txt"
  while read -r o; do
    objcopy -j '.compile_time_request' -O binary "$o" "${x}tmp.ctr"
    tr -s '\0' '\n' < "${x}tmp.ctr" >> "${x}compile_time_request.txt"
  done < "$list"
  python3 ./scripts/buildcommands.py -d "${x}klipper.dict" -k "${out}defconfig" \
    -t "$cc;as;ld;objcopy;objdump;strip" "${x}compile_time_request.txt" "${x}compile_time_request.c"
  "$cc" -iquote "$out" -iquote src -iquote "${out}board-generic/" "$@" -c "${x}compile_time_request.c" \
    -o "${x}compile_time_request.o"
}
#   build_mcu <outdir/> <excluded objects (space-separated, may be "")> <cc> <cflags...>
build_mcu() {
  local out="$1" excl="$2" cc="$3" o; shift 3
  mkdir -p "$out"
  [ -f "$out.config" ] || cp test/configs/linuxprocess.config "$out.config"
  make OUT="$out" KCONFIG_CONFIG="$PWD/$out.config" PYTHON=python3 olddefconfig
  make OUT="$out" KCONFIG_CONFIG="$PWD/$out.config" PYTHON=python3 CC="$cc" \
       CFLAGS="-iquote $out -iquote src -iquote ${out}board-generic/ -MD -Wall -ffunction-sections -fdata-sections -fno-delete-null-pointer-checks $*" \
       -j"$MAYHEM_JOBS" "${out}klipper.elf"
  # All firmware objects upstream linked into klipper.elf, minus the excluded ones.
  find "${out}src" -name '*.o' | LC_ALL=C sort > "${out}all-objs.txt"
  for o in $excl; do grep -vxF "${out}$o" "${out}all-objs.txt" > "${out}tmp.txt"; mv "${out}tmp.txt" "${out}all-objs.txt"; done
  # Link list = those, minus the two files the mayhem console replaces, plus the command tables:
  # upstream's own when nothing is excluded, else regenerated from the remaining objects (so an
  # excluded file's commands are not in the dispatch table).
  grep -v -e "^${out}src/linux/main.o\$" -e "^${out}src/linux/console.o\$" "${out}all-objs.txt" > "${out}objs.txt"
  if [ -z "$excl" ]; then
    echo "${out}compile_time_request.o" >> "${out}objs.txt"
  else
    mkdir -p "${out}ctr/"
    gen_ctr "${out}ctr/" "${out}all-objs.txt" "$out" "$cc" "$@"
    echo "${out}ctr/compile_time_request.o" >> "${out}objs.txt"
  fi
}

# 1) mcu_command: AFL-instrumented (file-input target: the firmware's own shutdown path longjmps
#    and its state is process-global, so one process per input), ASan+UBSan halting.
#    With ASan, clang gives every instrumented global its own ".compile_time_request" section, and
#    upstream's `objcopy -j .compile_time_request -O binary` then keeps only one of them, silently
#    dropping most commands/encoders from the generated tables (every input then dies on a NULL
#    encoder for "starting"). -fno-sanitize-address-globals-dead-stripping keeps one merged section
#    per object while still instrumenting globals.
CTR_FLAGS=""
case "$SANITIZER_FLAGS" in *address*) CTR_FLAGS="-fno-sanitize-address-globals-dead-stripping" ;; esac
#    UBSan vla-bound is relaxed (only that check): src/command.c:command_dispatch declares
#    `uint32_t args[num_args]`, a zero-length VLA for every argument-less command (get_config,
#    emergency_stop, ...). num_args is a uint8_t, so the bound can never be negative; the check would
#    otherwise abort on every valid input. ASan and the rest of UBSan stay on and halting.
case "$SANITIZER_FLAGS" in *undefined*|*vla-bound*) CTR_FLAGS="$CTR_FLAGS -fno-sanitize=vla-bound" ;; esac
#    src/debugcmds.c is left out of every fuzz firmware (mcu_command/canbus/usb/usbcan): by contract its
#    debug_read/debug_write commands read and write ANY address the host names, so fuzzing them only
#    reports that documented behaviour as out-of-bounds crashes, and debug_write would let an input
#    corrupt the firmware's own memory and taint every other report. The test build keeps it.
MCU_FUZZ_OUT="$OUTROOT/mcu-fuzz/"
build_mcu "$MCU_FUZZ_OUT" "src/debugcmds.o" afl-clang-fast -O1 $SANITIZER_FLAGS $CTR_FLAGS $DEBUG_FLAGS
afl-clang-fast -std=gnu11 -O1 $SANITIZER_FLAGS $DEBUG_FLAGS -iquote "$MCU_FUZZ_OUT" -iquote src \
  -iquote src/linux -iquote "${MCU_FUZZ_OUT}board-generic/" \
  mayhem/mcu_command/fuzz_console.c $(cat "${MCU_FUZZ_OUT}objs.txt") "$OUTROOT/lsan_off.o" \
  -lutil -lrt -lpthread -o "$OUTROOT/mcu_command"

# 1b) mcu_canbus / mcu_usb: the same firmware objects, but with one of upstream's generic transports
#     as the console instead of src/linux/console.c - CAN (src/generic/canserial.c + canbus.c, plus
#     lib/fast-hash as the CAN boards add it, e.g. src/stm32/Makefile canbus-src-y) or USB CDC-ACM
#     (src/generic/usb_cdc.c) - and a mayhem/ file playing the board's CAN/USB controller. The
#     transports declare their own commands/tasks/constants, so the compile-time tables are
#     regenerated with upstream's scripts/buildcommands.py, as the Makefile does, from the matching
#     object set.
#   build_xport <mcu outdir/> <name> "<sources>" <cc> <cflags...>
build_xport() {
  local out="$1" name="$2" srcs="$3" cc="$4"; shift 4
  local x="${out}$name/"
  mkdir -p "$x"
  local xobjs=() f o
  for f in $srcs; do
    o="$x$(basename "$f" .c).o"
    "$cc" -iquote "$out" -iquote src -iquote "${out}board-generic/" -Ilib/fast-hash -MD -Wall \
      -ffunction-sections -fdata-sections -fno-delete-null-pointer-checks "$@" -std=gnu11 \
      -c "$f" -o "$o"
    xobjs+=("$o")
  done
  grep -v '/compile_time_request.o$' "${out}objs.txt" > "${x}objs.txt"   # also drops ctr/
  { echo "${out}src/linux/main.o"; printf '%s\n' "${xobjs[@]}"; cat "${x}objs.txt"; } > "${x}ctr-objs.txt"
  gen_ctr "$x" "${x}ctr-objs.txt" "$out" "$cc" "$@"
  printf '%s\n' "${xobjs[@]}" "${x}compile_time_request.o" >> "${x}objs.txt"
}
build_xport "$MCU_FUZZ_OUT" can "src/generic/canserial.c src/generic/canbus.c lib/fast-hash/fasthash.c" \
  afl-clang-fast -O1 $SANITIZER_FLAGS $CTR_FLAGS $DEBUG_FLAGS
build_xport "$MCU_FUZZ_OUT" usb "src/generic/usb_cdc.c" \
  afl-clang-fast -O1 $SANITIZER_FLAGS $CTR_FLAGS $DEBUG_FLAGS
# gs_usb USB-to-CAN bridge: usb_canbus.c provides the canbus_* and usb_notify_* glue itself. It uses
# __packed, which the USB-CAN boards get from their CMSIS headers (cmsis_gcc.h); define it the same way.
build_xport "$MCU_FUZZ_OUT" usbcan "src/generic/usb_canbus.c src/generic/canserial.c lib/fast-hash/fasthash.c" \
  afl-clang-fast -O1 $SANITIZER_FLAGS $CTR_FLAGS $DEBUG_FLAGS "-D__packed=__attribute__((packed))"
for x in can:mcu_canbus:mcu_canbus/fuzz_canhw: usb:mcu_usb:mcu_usb/fuzz_usbhw: \
         usbcan:mcu_usbcan:mcu_usb/fuzz_usbhw:-DMAYHEM_USBCANBUS; do
  IFS=: read -r sub tgt src def <<<"$x"
  afl-clang-fast -std=gnu11 -O1 $SANITIZER_FLAGS $DEBUG_FLAGS $def -iquote "$MCU_FUZZ_OUT" -iquote src \
    -iquote src/generic -iquote src/linux -iquote "${MCU_FUZZ_OUT}board-generic/" \
    "mayhem/$src.c" $(cat "${MCU_FUZZ_OUT}$sub/objs.txt") "$OUTROOT/lsan_off.o" \
    -lutil -lrt -lpthread -o "$OUTROOT/$tgt"
done

# 2) chelper_msgblock: libFuzzer + standalone reproducer over klippy/chelper/msgblock.c.
CH="klippy/chelper"
for mode in fuzz standalone; do
  if [ "$mode" = fuzz ]; then eng="$LIB_FUZZING_ENGINE"; bin="$OUTROOT/chelper_msgblock";
  else eng="$STANDALONE_FUZZ_MAIN"; bin="$OUTROOT/chelper_msgblock-standalone"; fi
  $CC -std=gnu11 -O1 $SANITIZER_FLAGS $DEBUG_FLAGS -I"$CH" $eng \
    mayhem/chelper_msgblock/fuzz_msgblock.c "$CH/msgblock.c" "$CH/pyhelper.c" "$OUTROOT/lsan_off.o" \
    -lm -o "$bin"
done

# 3) chelper_serialqueue: libFuzzer + standalone reproducer over the host serial queue receive path
#    (serialqueue.c + its pollreactor/msgblock/pyhelper dependencies, as klippy/chelper builds them).
#    UBSan "function" is relaxed for this target only: pollreactor.c dispatches every fd/timer
#    callback through a generic `void (*)(void *, double)` pointer by design (serialqueue's
#    input_event/command_event take `struct serialqueue *`), which that check flags on every event.
SQ_FLAGS=""
case "$SANITIZER_FLAGS" in *undefined*|*function*) SQ_FLAGS="-fno-sanitize=function" ;; esac
for mode in fuzz standalone; do
  if [ "$mode" = fuzz ]; then eng="$LIB_FUZZING_ENGINE"; bin="$OUTROOT/chelper_serialqueue";
  else eng="$STANDALONE_FUZZ_MAIN"; bin="$OUTROOT/chelper_serialqueue-standalone"; fi
  $CC -std=gnu11 -O1 $SANITIZER_FLAGS $SQ_FLAGS $DEBUG_FLAGS -I"$CH" $eng \
    mayhem/chelper_serialqueue/fuzz_serialqueue.c "$CH/serialqueue.c" "$CH/pollreactor.c" \
    "$CH/msgblock.c" "$CH/pyhelper.c" "$OUTROOT/lsan_off.o" -lpthread -lm -o "$bin"
done

# 4) Functional-test build: the same firmware with upstream's normal optimisation and no
#    sanitizers/instrumentation; mayhem/test.sh drives it with klippy/msgproto.py.
MCU_TEST_OUT="$OUTROOT/mcu-test/"
build_mcu "$MCU_TEST_OUT" "" "$CC" -O2 $COVERAGE_FLAGS
$CC -std=gnu11 -O2 $COVERAGE_FLAGS -iquote "$MCU_TEST_OUT" -iquote src -iquote src/linux \
  -iquote "${MCU_TEST_OUT}board-generic/" \
  mayhem/mcu_command/fuzz_console.c $(cat "${MCU_TEST_OUT}objs.txt") \
  -lutil -lrt -lpthread -o "$OUTROOT/mcu_test"

echo "build.sh: done"
