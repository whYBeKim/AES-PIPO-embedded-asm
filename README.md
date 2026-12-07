Cryptographic Algorithm in Embedded Device. 
This project shows how to efficiently implement AES and PIPO block cipher on a constrained device

## License

This repository uses two licenses.

- **GPL-3.0-or-later**: the following files in `AES on AVR/AES_8bit Asm_fast/` are
  taken from or derived from [AVR-Crypto-Lib](https://github.com/cantora/avr-crypto-lib)
  by Daniel Otte. Each keeps the original copyright notice plus a "Modified by" line.
  The license text is in [`AES on AVR/LICENSE`](AES%20on%20AVR/LICENSE).
  - `aes_enc-asm.s`, `aes_keyschedule-asm.s`, `aes_sbox-asm.s`, `avr-asm-macros.s`,
    `Avr_crypto_lib.S`, `aes128_enc_nobr.s`, `aes192_enc_nobr.s`, `aes256_enc_nobr.s`,
    `aes_types.h`
- **MIT**: everything else ([`LICENSE`](LICENSE)).

A program that links the GPL files must comply with the GPL as a whole.
