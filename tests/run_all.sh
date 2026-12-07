#!/usr/bin/env bash
# Builds every implementation in this repository and runs its known-answer
# tests on simulators. Exit status is non-zero if any check fails.
#
# Tools, overridable through the environment:
#   AVR_GCC        avr-gcc
#   SIMAVR         simavr
#   SIMAVR_INCLUDE directory containing simavr/avr/avr_mcu_section.h
#                  (default: <simavr prefix>/include)
#   RISCV_GCC      riscv-none-elf-gcc   (needs rv32i/ilp32 newlib)
#   RV32_RUN       qemu-riscv32         (command that runs a static RV32 ELF;
#                                        see tools/qemu-riscv32-docker.sh)
#   ARM_GCC        arm-none-eabi-gcc
#   QEMU_ARM       qemu-system-arm      (needs machine mps2-an386)
# A platform whose tools are missing is reported as SKIP.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(dirname "$HERE")
OUT=${OUT:-$HERE/build}
AVR_GCC=${AVR_GCC:-avr-gcc}
SIMAVR=${SIMAVR:-simavr}
RISCV_GCC=${RISCV_GCC:-riscv-none-elf-gcc}
RV32_RUN=${RV32_RUN:-qemu-riscv32}
ARM_GCC=${ARM_GCC:-arm-none-eabi-gcc}
QEMU_ARM=${QEMU_ARM:-qemu-system-arm}
if [ -z "${SIMAVR_INCLUDE:-}" ] && command -v "$SIMAVR" >/dev/null 2>&1; then
	SIMAVR_INCLUDE=$(cd "$(dirname "$(command -v "$SIMAVR")")/.." && pwd)/include
fi

AES="$ROOT/AES on AVR/AES_8bit Asm_fast"
TB="$ROOT/AES on AVR/AES_8bit_asm_Test/AES_8bit_asm"
PAVR="$ROOT/PIPO on embedded device/8-bit AVR/PIPO_AVR"
PRV="$ROOT/PIPO on embedded device/32-bit RISC-V"
PM4="$ROOT/PIPO on embedded device/32-bit ARM Cortex-M4"

RESULTS=()
FAILED=0
record() {	# record STATUS NAME [LOG]
	RESULTS+=("$(printf '%-5s %s' "$1" "$2")")
	if [ "$1" = FAIL ]; then FAILED=1; [ -n "${3:-}" ] && echo "  see $3"; fi
}
have() { command -v "$1" >/dev/null 2>&1; }
# check NAME LOG: PASS if the log ends with "summary: pass=N fail=0", N > 0
check() {
	local s
	s=$(grep -o 'summary: pass=[0-9]* fail=[0-9]*' "$2" | tail -1)
	echo "$1: ${s:-no summary}"
	case "$s" in
	"summary: pass=0 "*|"") record FAIL "$1" "$2" ;;
	*" fail=0") record PASS "$1 (${s#summary: })" ;;
	*) record FAIL "$1 (${s#summary: })" "$2" ;;
	esac
}
build() {	# build NAME LOG command...: record a FAIL if the command fails
	local name=$1 log=$2; shift 2
	if ! "$@" >>"$log" 2>&1; then record FAIL "$name" "$log"; return 1; fi
}

rm -rf "$OUT"; mkdir -p "$OUT"

# ---------------------------------------------------------------- AVR -----
if have "$AVR_GCC" && have "$SIMAVR" && [ -f "${SIMAVR_INCLUDE:-/nonexistent}/simavr/avr/avr_mcu_section.h" ]; then
	echo "== AVR"
	ASM="$AVR_GCC -x assembler-with-cpp -c"
	CFLAGS="-Os -std=gnu99 -Wall -I$HERE/common -I$HERE/vectors -I$SIMAVR_INCLUDE"
	# The probe keeps the simavr .mmcu section; no -u __do_copy_data on purpose:
	# the AES sources must pull in the .data copy-down themselves.
	SIMLD="-Wl,--gc-sections -Wl,--undefined=_mmcu,--section-start=.mmcu=0x910000"
	sim() { timeout 300 "$SIMAVR" -m "$1" -f 16000000 "$2" 2>&1 | sed 's/^O://' | grep -v -E '^Loaded|sleeping with interrupts off'; }

	# AES: original Atmel Studio project, then one test image per variant
	B="$OUT/avr_aes"; mkdir -p "$B"; L="$B/build.log"; ok=1
	for f in aes_enc-asm aes_keyschedule-asm aes_sbox-asm avr-asm-macros aes128_enc_nobr aes192_enc_nobr aes256_enc_nobr; do
		build "AVR AES: assemble $f.s" "$L" $ASM -mmcu=atmega328p "$AES/$f.s" -o "$B/$f.o" || ok=0
	done
	build "AVR AES: assemble Avr_crypto_lib.S" "$L" $ASM -mmcu=atmega328p "$AES/Avr_crypto_lib.S" -o "$B/Avr_crypto_lib.o" || ok=0
	if [ $ok = 1 ] &&
	   build "AVR AES: Atmel project (main.c)" "$L" "$AVR_GCC" -mmcu=atmega328p -Os -c "$AES/main.c" -o "$B/main.o" &&
	   build "AVR AES: Atmel project (main.c)" "$L" sh -c "cd '$B' && '$AVR_GCC' -mmcu=atmega328p -Wl,--gc-sections -o project.elf aes_enc-asm.o aes_keyschedule-asm.o aes_sbox-asm.o aes256_enc_nobr.o aes192_enc_nobr.o avr-asm-macros.o Avr_crypto_lib.o main.o aes128_enc_nobr.o"; then
		record PASS "AVR AES: Atmel project builds"
	fi
	build "AVR: probe" "$L" $ASM -mmcu=atmega328p "$HERE/common/avr_call_probe.S" -o "$B/probe.o"
	build "AVR: early_data" "$L" "$AVR_GCC" -mmcu=atmega328p -Os -c "$HERE/avr/early_data.c" -o "$B/early_data.o"
	for V in FAST ORIGIN NOBR128 NOBR192 NOBR256 FAST_EARLY_DATA; do
		case $V in
		FAST|FAST_EARLY_DATA) objs="aes_enc-asm.o aes_keyschedule-asm.o"; def=VARIANT_FAST ;;
		ORIGIN) objs="aes_keyschedule-asm.o Avr_crypto_lib.o aes_sbox-asm.o"; def=VARIANT_ORIGIN ;;
		*) objs="aes${V#NOBR}_enc_nobr.o aes_keyschedule-asm.o"; def=VARIANT_$V ;;
		esac
		extra=""; [ $V = FAST_EARLY_DATA ] && objs="early_data.o $objs" && extra="-Wl,--undefined=early_data"
		log="$B/test_$V.log"
		build "AVR AES $V" "$log" "$AVR_GCC" -mmcu=atmega328p $CFLAGS -D$def -c "$HERE/avr/test_aes.c" -o "$B/test_$V.o" &&
		build "AVR AES $V" "$log" sh -c "cd '$B' && '$AVR_GCC' -mmcu=atmega328p $SIMLD $extra -o test_$V.elf $objs probe.o test_$V.o" &&
		{ sim atmega328p "$B/test_$V.elf" >>"$log"; check "AVR AES $V" "$log"; }
	done

	# AES test bench: project build for ATmega128, test on ATmega1284P
	B="$OUT/avr_testbench"; mkdir -p "$B/m128" "$B/m1284"; L="$B/build.log"; ok=1
	for f in AVR_macro Count_Addition_Asm MixColumns MixColumns_asm_Progm Subbyte_ShiftRow; do
		build "AVR test bench: assemble $f.s" "$L" $ASM -mmcu=atmega128 -I"$TB" "$TB/$f.s" -o "$B/m128/$f.o" || ok=0
		build "AVR test bench: assemble $f.s" "$L" $ASM -mmcu=atmega1284p -I"$TB" "$TB/$f.s" -o "$B/m1284/$f.o" || ok=0
	done
	for f in AES_fun main; do
		build "AVR test bench: compile $f.c" "$L" "$AVR_GCC" -mmcu=atmega128 -Os -std=gnu99 -I"$TB" -c "$TB/$f.c" -o "$B/m128/$f.o" || ok=0
	done
	[ $ok = 1 ] && build "AVR test bench: Atmel project" "$L" sh -c "'$AVR_GCC' -mmcu=atmega128 -Wl,--gc-sections -o '$B/project.elf' '$B'/m128/*.o" &&
		record PASS "AVR test bench: Atmel project builds"
	log="$B/test.log"
	build "AVR test bench" "$log" "$AVR_GCC" -mmcu=atmega1284p -Os -std=gnu99 -I"$TB" -c "$TB/AES_fun.c" -o "$B/m1284/AES_fun.o" &&
	build "AVR test bench" "$log" $ASM -mmcu=atmega1284p "$HERE/common/avr_call_probe.S" -o "$B/m1284/probe.o" &&
	build "AVR test bench" "$log" "$AVR_GCC" -mmcu=atmega1284p $CFLAGS -I"$TB" -c "$HERE/avr/test_testbench.c" -o "$B/m1284/test.o" &&
	build "AVR test bench" "$log" sh -c "'$AVR_GCC' -mmcu=atmega1284p $SIMLD -o '$B/test.elf' '$B'/m1284/*.o" &&
	{ sim atmega1284p "$B/test.elf" >>"$log"; check "AVR AES test bench" "$log"; }

	# PIPO AVR: project build for ATmega128, test on ATmega328P
	B="$OUT/avr_pipo"; mkdir -p "$B"; L="$B/build.log"
	build "AVR PIPO: Atmel project" "$L" $ASM -mmcu=atmega128 "$PAVR/Asm.s" -o "$B/Asm_m128.o" &&
	build "AVR PIPO: Atmel project" "$L" "$AVR_GCC" -mmcu=atmega128 -O3 -c "$PAVR/main.c" -o "$B/main.o" &&
	build "AVR PIPO: Atmel project" "$L" "$AVR_GCC" -mmcu=atmega128 -o "$B/project.elf" "$B/main.o" "$B/Asm_m128.o" &&
		record PASS "AVR PIPO: Atmel project builds"
	log="$B/test.log"
	build "AVR PIPO" "$log" $ASM -mmcu=atmega328p "$PAVR/Asm.s" -o "$B/Asm.o" &&
	build "AVR PIPO" "$log" $ASM -mmcu=atmega328p "$HERE/common/avr_call_probe.S" -o "$B/probe.o" &&
	build "AVR PIPO" "$log" "$AVR_GCC" -mmcu=atmega328p $CFLAGS -c "$HERE/avr/test_pipo.c" -o "$B/test.o" &&
	build "AVR PIPO" "$log" "$AVR_GCC" -mmcu=atmega328p $SIMLD -o "$B/test.elf" "$B/Asm.o" "$B/probe.o" "$B/test.o" &&
	{ sim atmega328p "$B/test.elf" >>"$log"; check "AVR PIPO" "$log"; }
else
	record SKIP "AVR (needs $AVR_GCC, $SIMAVR and SIMAVR_INCLUDE)"
fi

# ------------------------------------------------------------ RISC-V -----
if have "$RISCV_GCC" && have "${RV32_RUN%% *}"; then
	echo "== RISC-V"
	B="$OUT/riscv"; mkdir -p "$B"
	CC="$RISCV_GCC -march=rv32i -mabi=ilp32 -O1 -I$HERE/common -I$HERE/vectors"
	for v in 1 2; do
		log="$B/test_ver$v.log"
		build "RISC-V PIPO_ver$v" "$log" $CC -static -DVER=$v -o "$B/test_ver$v.elf" \
			"$HERE/riscv/test_pipo.c" "$HERE/riscv/call_probe.S" "$PRV/PIPO_ver$v.S" &&
		{ $RV32_RUN "$B/test_ver$v.elf" >>"$log" 2>&1; check "RISC-V PIPO_ver$v" "$log"; }
	done
else
	record SKIP "RISC-V (needs $RISCV_GCC and $RV32_RUN)"
fi

# --------------------------------------------------------- Cortex-M4 -----
if have "$ARM_GCC" && have "$QEMU_ARM"; then
	echo "== Cortex-M4"
	B="$OUT/arm"; mkdir -p "$B"
	CF="-mcpu=cortex-m4 -mthumb -O1 -ffreestanding -I$HERE/common -I$HERE/vectors"
	# instruction lines only: drop comments, whitespace and the translated directives
	norm() { sed -e 's/[;@].*//' -e 's/[[:space:]]\+/ /g; s/^ //; s/ $//' |
		grep -v -E '^$|^\.(syntax|cpu|thumb|text|global|type|thumb_func)|^(AREA|ENTRY|EXPORT|END)( |$)|^__PIPO:?$'; }
	for v in 1 2; do
		log="$B/test_ver$v.log"
		"$HERE/arm/armasm2gas.sh" "$PM4/PIPO_ver$v.s" > "$B/PIPO_ver$v.gas.s"
		if diff <(tr -d '\r' < "$PM4/PIPO_ver$v.s" | norm) <(norm < "$B/PIPO_ver$v.gas.s") >"$B/conv_ver$v.diff"; then
			record PASS "Cortex-M4 PIPO_ver$v: GNU as translation keeps every instruction line"
		else
			record FAIL "Cortex-M4 PIPO_ver$v: GNU as translation changed instructions" "$B/conv_ver$v.diff"
		fi
		build "Cortex-M4 PIPO_ver$v" "$log" "$ARM_GCC" $CF -DVER=$v -nostartfiles --specs=nano.specs --specs=nosys.specs \
			-T "$HERE/arm/link.ld" -o "$B/test_ver$v.elf" "$HERE/arm/startup.c" "$HERE/arm/test_pipo.c" \
			"$HERE/arm/call_probe.S" "$B/PIPO_ver$v.gas.s" &&
		{ timeout 300 "$QEMU_ARM" -M mps2-an386 -nographic -monitor none -serial none \
			-semihosting-config enable=on,target=native -kernel "$B/test_ver$v.elf" >>"$log" 2>&1
		  check "Cortex-M4 PIPO_ver$v" "$log"; }
	done
else
	record SKIP "Cortex-M4 (needs $ARM_GCC and $QEMU_ARM)"
fi

echo
echo "== Results"
printf '%s\n' "${RESULTS[@]}"
exit $FAILED
