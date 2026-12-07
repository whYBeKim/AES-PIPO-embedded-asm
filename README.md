# Assembly-Cryptography

Hand-written assembly implementations of AES and the PIPO block cipher for
constrained devices: 8-bit AVR, 32-bit RISC-V (RV32I) and ARM Cortex-M4.

## Contents

| Algorithm | Platform | Path | Variant | Notes |
|---|---|---|---|---|
| AES-128/192/256 encryption | AVR (ATmega328P) | `AES on AVR/AES_8bit Asm_fast/aes_enc-asm.s` | Looped rounds; SubBytes+ShiftRows+MixColumns per column from two RAM tables, S(x) and 2·S(x) | Not avr-gcc ABI compliant (r1–r17 not restored) |
| AES-128/192/256 encryption | AVR (ATmega328P) | `AES on AVR/AES_8bit Asm_fast/aes{128,192,256}_enc_nobr.s` | Fully unrolled, no branches | Caller XORs block bytes 0–13 with round key 0 beforehand; not ABI compliant |
| AES-128/192/256 encryption | AVR (ATmega328P) | `AES on AVR/AES_8bit Asm_fast/Avr_crypto_lib.S` | Original AVR-Crypto-Lib code, symbols renamed `*_origin` | ABI compliant; S-box in flash |
| AES key expansion | AVR (ATmega328P) | `AES on AVR/AES_8bit Asm_fast/aes_keyschedule-asm.s` | AVR-Crypto-Lib, S-box read from RAM | Used by all three encryption variants |
| AES-128, AES-128-CTR | AVR (ATmega128) | `AES on AVR/AES_8bit_asm_Test/` | C with assembly parts, FACE-Light CTR experiment | Development test bench |
| PIPO-64/128 | AVR (ATmega128) | `PIPO on embedded device/8-bit AVR/PIPO_AVR/Asm.s` | Bitsliced, one block, round keys on the fly | Ciphertext written back little-endian |
| PIPO-64/128 | RV32I | `PIPO on embedded device/32-bit RISC-V/PIPO_ver1.S` | One block | s2–s11 not restored |
| PIPO-64/128 | RV32I | `PIPO on embedded device/32-bit RISC-V/PIPO_ver2.S` | Four blocks in parallel (one per byte lane) | Output block order reversed; s2–s11 not restored |
| PIPO-64/128 | Cortex-M4 | `PIPO on embedded device/32-bit ARM Cortex-M4/PIPO_ver1.s` | One block, precomputed round keys | Keil armasm syntax |
| PIPO-64/128 | Cortex-M4 | `PIPO on embedded device/32-bit ARM Cortex-M4/PIPO_ver2.s` | Four blocks in parallel (one per byte lane) | Keil armasm syntax |

Each source file starts with a header giving the entry point, argument
registers, clobbered registers and the byte order of block and key.

## Interfaces

| Routine | Block | Key argument |
|---|---|---|
| AES `aesN_init(key, ctx)` then `aesN_enc(block, ctx)` | 16 bytes, FIPS-197 order, in place | `ctx`: `aesN_ctx_t` from `aes_types.h` |
| PIPO AVR `PIPO_enc(p, m)` | 8 bytes big-endian in; ciphertext written to `p` little-endian | `m`: 16 bytes, big-endian |
| PIPO RV32 `enc_round(text, key)` | ver1: 8 bytes, ver2: 32 bytes; big-endian blocks, in place | 16 bytes = little-endian words `{K1, K0, K3, K2}` (K0 = least significant word) |
| PIPO M4 `__PIPO(text, rk)` | ver1: 8 bytes, ver2: 32 bytes; big-endian blocks, in place | 112 bytes: 14 round keys, each two little-endian words `{high, low}`, round number XORed into the lowest byte |

`aesN_enc` and `aesN_enc_nobr` overwrite the avr-gcc call-saved registers
r2–r17 and leave r1 non-zero. From C, call them through a wrapper such as:

```asm
; void aes128_enc_safe(void *block, aes128_ctx_t *ctx)
    .global aes128_enc_safe
aes128_enc_safe:
    .irp i, 2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17
    push r\i
    .endr
    call aes128_enc
    .irp i, 17,16,15,14,13,12,11,10,9,8,7,6,5,4,3,2
    pop r\i
    .endr
    clr r1
    ret
```

The RAM tables used by `aes_enc-asm.s`, `aes_keyschedule-asm.s` and
`aes*_enc_nobr.s` must start on a 256-byte boundary. Link these objects before
any other object with `.data` so the tables start at the beginning of RAM, and
make sure `.data` is copied at startup: add `-Wl,-u,__do_copy_data` if no C
file in the program has initialized data.

## Building

The AVR projects are Atmel Studio 7 solutions (`*.atsln`). Command-line builds
with current toolchains:

**AES, AVR** (`AES on AVR/AES_8bit Asm_fast`). The sources include
`"avr-asm-macros.S"` while the file is named `avr-asm-macros.s`, so on a
case-sensitive file system provide that name in an include directory:

```sh
cd "AES on AVR/AES_8bit Asm_fast"
B=/tmp/aes-avr-build; mkdir -p "$B/inc"
ln -sf "$PWD/avr-asm-macros.s" "$B/inc/avr-asm-macros.S"
for f in aes_enc-asm aes_keyschedule-asm aes_sbox-asm avr-asm-macros \
         aes128_enc_nobr aes192_enc_nobr aes256_enc_nobr; do
  avr-gcc -mmcu=atmega328p -x assembler-with-cpp -I"$B/inc" -c $f.s -o "$B/$f.o"
done
avr-gcc -mmcu=atmega328p -x assembler-with-cpp -I"$B/inc" -c Avr_crypto_lib.S -o "$B/Avr_crypto_lib.o"
avr-gcc -mmcu=atmega328p -Os -c main.c -o "$B/main.o"
avr-gcc -mmcu=atmega328p -Wl,--gc-sections -o "$B/aes.elf" \
  "$B"/aes_enc-asm.o "$B"/aes_keyschedule-asm.o "$B"/aes_sbox-asm.o \
  "$B"/aes256_enc_nobr.o "$B"/aes192_enc_nobr.o "$B"/avr-asm-macros.o \
  "$B"/Avr_crypto_lib.o "$B"/main.o "$B"/aes128_enc_nobr.o
```

**AES test bench, AVR** (`AES on AVR/AES_8bit_asm_Test`): target ATmega128.
With GCC 14 or later, compile `AES_fun.c` with `-fpermissive` (it relies on
implicit `int` and an `int16_t *` to `u8 *` conversion that newer GCC rejects).

**PIPO, AVR**: `avr-gcc -mmcu=atmega128 -x assembler-with-cpp -c Asm.s`.

**PIPO, RISC-V**: `riscv-none-elf-gcc -march=rv32i -mabi=ilp32 -c PIPO_ver1.S`.
Both versions export `enc_round`; link only one of them.

**PIPO, Cortex-M4**: the files use Keil armasm directives and assemble as is
with Keil MDK. For GNU as, translate the directives (instruction lines stay
unchanged):

```sh
tr -d '\r' < PIPO_ver1.s | sed -e 's/;/@/' \
  -e 's/^[[:space:]]*AREA .*/\t.syntax unified\n\t.cpu cortex-m4\n\t.thumb\n\t.text/' \
  -e 's/^[[:space:]]*ENTRY[[:space:]]*$//' \
  -e 's/^[[:space:]]*EXPORT[[:space:]]\+\([A-Za-z_0-9]\+\)[[:space:]]*$/\t.global \1\n\t.type \1, %function/' \
  -e 's/^\(__PIPO\)[[:space:]]*$/\t.thumb_func\n\1:/' \
  -e 's/^[[:space:]]*END[[:space:]]*$//' > pipo_ver1_gas.s
arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -c pipo_ver1_gas.s
```

## Testing

All implementations were run on simulators against known-answer vectors. The
test harnesses are not part of this repository.

| Code | Simulator | Vectors |
|---|---|---|
| AES (all variants, key expansion) | simavr, ATmega328P | FIPS-197 Appendix B and C.1–C.3, plus random vectors checked against PyCryptodome |
| AES test bench (`AES_encrypt*`) | simavr, ATmega1284P | FIPS-197 AES-128 vectors, random vectors |
| PIPO, AVR | simavr, ATmega328P | Reference test vector, plus random vectors from the reference code |
| PIPO, RISC-V | qemu-riscv32 (user mode) | Same as above |
| PIPO, Cortex-M4 | qemu-system-arm, `mps2-an386` | Same as above |

PIPO-64/128 reference test vector ([PIPO-Blockcipher](https://github.com/PIPO-Blockcipher/PIPO-Blockcipher)):
key `0x6DC416DD_779428D2_7E1D20AD_2E152297`, plaintext `0x098552F6_1E270026`,
ciphertext `0x6B6B2981_AD5D0327`.

## References

- FIPS 197, *Advanced Encryption Standard (AES)*.
- *PIPO: A Lightweight Block Cipher with Efficient Higher-Order Masking Software
  Implementations*, ICISC 2020,
  [doi:10.1007/978-3-030-68890-5_6](https://doi.org/10.1007/978-3-030-68890-5_6).
  Reference code: <https://github.com/PIPO-Blockcipher/PIPO-Blockcipher>
- Y. Kim and S. C. Seo, *Efficient Implementation of AES and CTR_DRBG on 8-Bit
  AVR-Based Sensor Nodes*, IEEE Access 9, 2021.
  [doi:10.1109/ACCESS.2021.3059623](https://doi.org/10.1109/ACCESS.2021.3059623)

## Credits

The AVR AES key expansion, the `*_origin` encryption, the flash S-box, the
assembler macros and `aes_types.h` come from
[AVR-Crypto-Lib](https://github.com/cantora/avr-crypto-lib) by Daniel Otte;
`aes_enc-asm.s` and `aes*_enc_nobr.s` are derived from its `aes_enc-asm.S`.

## License

This repository uses two licenses.

- **GPL-3.0-or-later**: these files in `AES on AVR/AES_8bit Asm_fast/` are taken
  from or derived from AVR-Crypto-Lib. Each keeps the original copyright notice
  plus a "Modified by" line. License text:
  [`AES on AVR/LICENSE`](AES%20on%20AVR/LICENSE).
  - `aes_enc-asm.s`, `aes_keyschedule-asm.s`, `aes_sbox-asm.s`, `avr-asm-macros.s`,
    `Avr_crypto_lib.S`, `aes128_enc_nobr.s`, `aes192_enc_nobr.s`, `aes256_enc_nobr.s`,
    `aes_types.h`
- **MIT**: everything else ([`LICENSE`](LICENSE)).

A program that links the GPL files must comply with the GPL as a whole.
