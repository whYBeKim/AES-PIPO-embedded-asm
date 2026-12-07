# AES-PIPO-embedded-asm

Hand-written assembly implementations of AES and the PIPO block cipher for
constrained devices: 8-bit AVR, 32-bit RISC-V (RV32I) and ARM Cortex-M4.

## Contents

| Algorithm | Platform | Path | Variant | Notes |
|---|---|---|---|---|
| AES-128/192/256 encryption | AVR (ATmega328P) | `AES on AVR/AES_8bit Asm_fast/aes_enc-asm.s` | Looped rounds; SubBytes+ShiftRows+MixColumns per column from two RAM tables, S(x) and 2·S(x) | 512 bytes of RAM tables |
| AES-128/192/256 encryption | AVR (ATmega328P) | `AES on AVR/AES_8bit Asm_fast/aes{128,192,256}_enc_nobr.s` | Fully unrolled, no branches | Caller XORs block bytes 0–13 with round key 0 beforehand |
| AES-128/192/256 encryption | AVR (ATmega328P) | `AES on AVR/AES_8bit Asm_fast/Avr_crypto_lib.S` | Original AVR-Crypto-Lib code, symbols renamed `*_origin` | S-box in flash |
| AES key expansion | AVR (ATmega328P) | `AES on AVR/AES_8bit Asm_fast/aes_keyschedule-asm.s` | AVR-Crypto-Lib, S-box read from RAM | Used by all three encryption variants |
| AES-128, AES-128-CTR | AVR (ATmega128) | `AES on AVR/AES_8bit_asm_Test/` | C with assembly parts, FACE-Light CTR experiment | Development test bench |
| PIPO-64/128 | AVR (ATmega128) | `PIPO on embedded device/8-bit AVR/PIPO_AVR/Asm.s` | Bitsliced, one block, round keys on the fly | Block and key as big-endian bytes |
| PIPO-64/128 | RV32I | `PIPO on embedded device/32-bit RISC-V/PIPO_ver1.S` | One block | Only RV32I instructions |
| PIPO-64/128 | RV32I | `PIPO on embedded device/32-bit RISC-V/PIPO_ver2.S` | Four blocks in parallel (one per byte lane) | P-layer masks from a `.data` table |
| PIPO-64/128 | Cortex-M4 | `PIPO on embedded device/32-bit ARM Cortex-M4/PIPO_ver1.s` | One block, precomputed round keys | Keil armasm syntax |
| PIPO-64/128 | Cortex-M4 | `PIPO on embedded device/32-bit ARM Cortex-M4/PIPO_ver2.s` | Four blocks in parallel (one per byte lane) | Keil armasm syntax |

Each source file starts with a header giving the entry point, argument
registers, register usage and the byte order of block and key.

## Interfaces

| Routine | Block | Key argument |
|---|---|---|
| AES `aesN_init(key, ctx)` then `aesN_enc(block, ctx)` | 16 bytes, FIPS-197 order, in place | `ctx`: `aesN_ctx_t` from `aes_types.h` |
| PIPO AVR `PIPO_enc(p, m)` | 8 bytes, big-endian, in place | `m`: 16 bytes, big-endian |
| PIPO RV32 `enc_round(text, key)` | ver1: 8 bytes, ver2: 32 bytes; big-endian blocks, in place | 16 bytes = little-endian words `{K1, K0, K3, K2}` (K0 = least significant word) |
| PIPO M4 `__PIPO(text, rk)` | ver1: 8 bytes, ver2: 32 bytes; big-endian blocks, in place | 112 bytes: 14 round keys, each two little-endian words `{high, low}`, round number XORed into the lowest byte |

Every entry point follows the C calling convention of its platform (avr-gcc,
RISC-V ILP32, AAPCS) and can be called directly from C.

`aes_enc-asm.s`, `aes_keyschedule-asm.s` and `aes*_enc_nobr.s` keep their S-box
tables in RAM (`.data`): 512 bytes for `aes_enc-asm.s` and for each
`aes*_enc_nobr.s`, 256 bytes for `aes_keyschedule-asm.s`. The tables are
256-byte aligned, so the linker may insert up to 255 bytes of padding in front
of them.

## Building

The AVR projects are Atmel Studio 7 solutions (`*.atsln`). Command-line builds
with current toolchains:

**AES, AVR** (`AES on AVR/AES_8bit Asm_fast`):

```sh
cd "AES on AVR/AES_8bit Asm_fast"
B=/tmp/aes-avr-build; mkdir -p "$B"
for f in aes_enc-asm aes_keyschedule-asm aes_sbox-asm avr-asm-macros \
         aes128_enc_nobr aes192_enc_nobr aes256_enc_nobr; do
  avr-gcc -mmcu=atmega328p -x assembler-with-cpp -c $f.s -o "$B/$f.o"
done
avr-gcc -mmcu=atmega328p -x assembler-with-cpp -c Avr_crypto_lib.S -o "$B/Avr_crypto_lib.o"
avr-gcc -mmcu=atmega328p -Os -c main.c -o "$B/main.o"
avr-gcc -mmcu=atmega328p -Wl,--gc-sections -o "$B/aes.elf" \
  "$B"/aes_enc-asm.o "$B"/aes_keyschedule-asm.o "$B"/aes_sbox-asm.o \
  "$B"/aes256_enc_nobr.o "$B"/aes192_enc_nobr.o "$B"/avr-asm-macros.o \
  "$B"/Avr_crypto_lib.o "$B"/main.o "$B"/aes128_enc_nobr.o
```

**AES test bench, AVR** (`AES on AVR/AES_8bit_asm_Test`): target ATmega128;
assemble the `.s` files with `-x assembler-with-cpp`.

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

Each routine was also called with marker values in the callee-saved registers,
to check that it returns them unchanged.

## Changes to the original code

Fixes made in 2026 while cleaning up this repository (see the git history for
details):

- **AVR AES**: `aes*_enc` and `aes*_enc_nobr` now save r2–r17 and clear r1 as
  the avr-gcc ABI requires; this adds 16 PUSH, 16 POP and one CLR per call.
  Before, they had to be called through a wrapper.
- **AVR AES**: the RAM S-box tables are 256-byte aligned (`.balign 256`) and
  the files reference `__do_copy_data`. Before, other `.data` linked in front
  of them, or a program without initialized C data, gave wrong ciphertexts.
- **AVR AES**: the sources include `avr-asm-macros.s` by its actual name, so
  they build on case-sensitive file systems.
- **PIPO, AVR**: the ciphertext is written back big-endian like the plaintext
  (it was little-endian).
- **PIPO, RISC-V**: `enc_round` saves s2–s11, and `PIPO_ver2.S` writes the
  four blocks back in input order (they came out reversed).
- **AES test bench**: `MixColumns_asm` and `MixColumns_asm_Progm` save r2;
  `AES_fun.c` compiles with GCC 14 and later.
- Comments are in English, and every source file has a header.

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
  plus "Modified by" lines. License text:
  [`AES on AVR/LICENSE`](AES%20on%20AVR/LICENSE).
  - `aes_enc-asm.s`, `aes_keyschedule-asm.s`, `aes_sbox-asm.s`, `avr-asm-macros.s`,
    `Avr_crypto_lib.S`, `aes128_enc_nobr.s`, `aes192_enc_nobr.s`, `aes256_enc_nobr.s`,
    `aes_types.h`
- **MIT**: everything else ([`LICENSE`](LICENSE)).

A program that links the GPL files must comply with the GPL as a whole.
