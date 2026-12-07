/* aes_enc-asm.S */
/*
    This file is part of the AVR-Crypto-Lib.
    Copyright (C) 2008, 2009  Daniel Otte (daniel.otte@rub.de)

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/
/**
 * \file     aes_enc-asm.S
 * \email    daniel.otte@rub.de
 * \author   Daniel Otte 
 * \date     2009-01-10
 * \license  GPLv3 or later
 * 
 */
/*
 * Modified by YoungBeom Kim, 2020: new round function: SubBytes, ShiftRows and MixColumns
 * are computed column by column from two 256-byte RAM tables (SBOX_TABLE = S(x),
 * MIX2_TABLE = 2*S(x)) instead of LPM S-box lookups and xtime; the state is kept
 * in r0-r15 and r2-r17 are no longer saved.
 * Modified by YoungBeom Kim, 2026: include avr-asm-macros.s by its actual file name.
 * Modified by YoungBeom Kim, 2026: align the RAM tables with .balign 256 and reference __do_copy_data.
 * Modified by YoungBeom Kim, 2026: save/restore r2-r17 and clear r1 on return (avr-gcc ABI).
 */

/*
 * AES-128/192/256 encryption for 8-bit AVR (avr-gcc; the Atmel Studio project
 * targets ATmega328P). Round keys come from aes_keyschedule-asm.s.
 *
 * Entry points (arguments in avr-gcc registers):
 *   void aes128_enc(void *state, aes128_ctx_t *ctx);   state: r24:r25, ctx: r22:r23
 *   void aes192_enc(void *state, aes192_ctx_t *ctx);
 *   void aes256_enc(void *state, aes256_ctx_t *ctx);
 *   aes_encrypt_core: state r24:r25, round keys r22:r23, number of rounds r20.
 *   The 16-byte block at state is encrypted in place.
 *
 * Registers: state in r0-r15, temporaries in r16-r23 and r25, round counter
 *   in r24, X = round-key pointer, Z/Y = S-box/MIX2 table pointers.
 *   Follows the avr-gcc ABI: r2-r17 and r28:r29 are pushed and popped, and
 *   r1 (zero register) is cleared before returning.
 *
 * Data layout: SBOX_TABLE = S(x) and MIX2_TABLE = 2*S(x) (GF(2^8) doubling
 *   of the S-box output) are 256-byte tables in .data, i.e. in RAM. Addresses
 *   are formed as hi8(table):x (r31 or r29 = table page, r30 or r28 = x), so
 *   both tables must start on a 256-byte boundary: .balign 256 puts SBOX_TABLE
 *   on one (the linker pads in front if needed) and MIX2_TABLE follows it
 *   directly. The file references __do_copy_data so that avr-libc copies the
 *   tables from flash to RAM at startup.
 */
//.arch atmega128
.data

/* The RAM tables must start on a 256-byte boundary (addresses are formed as
   hi8(table):x); referencing __do_copy_data makes avr-libc copy .data to RAM
   at startup even if no C file has initialized data. */
.global __do_copy_data
.balign 256
SBOX_TABLE:
.byte	0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76, \
		0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0, \
		0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15, \
		0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75, \
		0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84, \
		0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf, \
		0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8, \
		0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2, \
		0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73, \
		0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb, \
		0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79, \
		0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08, \
		0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a, \
		0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e, \
		0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf, \
		0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16

MIX2_TABLE:
.byte	0xc6,0xf8,0xee,0xf6,0xff,0xd6,0xde,0x91,0x60,0x02,0xce,0x56,0xe7,0xb5,0x4d,0xec, \
		0x8f,0x1f,0x89,0xfa,0xef,0xb2,0x8e,0xfb,0x41,0xb3,0x5f,0x45,0x23,0x53,0xe4,0x9b, \
		0x75,0xe1,0x3d,0x4c,0x6c,0x7e,0xf5,0x83,0x68,0x51,0xd1,0xf9,0xe2,0xab,0x62,0x2a, \
		0x08,0x95,0x46,0x9d,0x30,0x37,0x0a,0x2f,0x0e,0x24,0x1b,0xdf,0xcd,0x4e,0x7f,0xea, \
		0x12,0x1d,0x58,0x34,0x36,0xdc,0xb4,0x5b,0xa4,0x76,0xb7,0x7d,0x52,0xdd,0x5e,0x13, \
		0xa6,0xb9,0x00,0xc1,0x40,0xe3,0x79,0xb6,0xd4,0x8d,0x67,0x72,0x94,0x98,0xb0,0x85, \
		0xbb,0xc5,0x4f,0xed,0x86,0x9a,0x66,0x11,0x8a,0xe9,0x04,0xfe,0xa0,0x78,0x25,0x4b, \
		0xa2,0x5d,0x80,0x05,0x3f,0x21,0x70,0xf1,0x63,0x77,0xaf,0x42,0x20,0xe5,0xfd,0xbf, \
		0x81,0x18,0x26,0xc3,0xbe,0x35,0x88,0x2e,0x93,0x55,0xfc,0x7a,0xc8,0xba,0x32,0xe6, \
		0xc0,0x19,0x9e,0xa3,0x44,0x54,0x3b,0x0b,0x8c,0xc7,0x6b,0x28,0xa7,0xbc,0x16,0xad, \
		0xdb,0x64,0x74,0x14,0x92,0x0c,0x48,0xb8,0x9f,0xbd,0x43,0xc4,0x39,0x31,0xd3,0xf2, \
		0xd5,0x8b,0x6e,0xda,0x01,0xb1,0x9c,0x49,0xd8,0xac,0xf3,0xcf,0xca,0xf4,0x47,0x10, \
		0x6f,0xf0,0x4a,0x5c,0x38,0x57,0x73,0x97,0xcb,0xa1,0xe8,0x3e,0x96,0x61,0x0d,0x0f, \
		0xe0,0x7c,0x71,0xcc,0x90,0x06,0xf7,0x1c,0xc2,0x6a,0xae,0x69,0x17,0x99,0x3a,0x27, \
		0xd9,0xeb,0x2b,0x22,0xd2,0xa9,0x07,0x33,0x2d,0x3c,0x15,0xc9,0x87,0xaa,0x50,0xa5, \
		0x03,0x59,0x09,0x1a,0x65,0xd7,0x84,0xd0,0x82,0x29,0x5a,0x1e,0x7b,0xa8,0x6d,0x2c 

.text


#include "avr-asm-macros.s"
/*
 * param a: r24
 * param b: r22
 * param reducer: r0
 */
.global aes256_enc
aes256_enc:
	ldi r20, 14
	rjmp aes_encrypt_core

.global aes192_enc
aes192_enc:
	ldi r20, 12
	rjmp aes_encrypt_core

.global aes128_enc
aes128_enc:
	ldi r20, 10

/* Block byte 4*c+r (AES state column c, row r) is kept in register STcr. */
ST00 =	0
ST01 =  1
ST02 =  2
ST03 =  3
ST10 =  4
ST11 =  5
ST12 =  6
ST13 =  7
ST20 =  8
ST21 =  9
ST22 = 10
ST23 = 11
ST30 = 12
ST31 = 13
ST32 = 14
ST33 = 15
M0 = 16
M1 = 17
M2 = 18
M3 = 19
T0 = 20
T1 = 21
T2 = 22
T3 = 23
CTR = 24

/*
 * param state:  r24:r25
 * param ks:     r22:r23
 * param rounds: r20   
 */
.global aes_encrypt_core
aes_encrypt_core:
	push_range 2, 17	/* avr-gcc call-saved registers overwritten below */
	push r28
	push r29
	push r24
	push r25
	movw r26, r22
	movw r30, r24
	mov  CTR, r20
	clt
	
	.irp row, 0, 1, 2, 3
		.irp col, 0, 1, 2, 3
			ld ST\row\col, Z+
		.endr
	.endr
	

	ldi r31, hi8(SBOX_TABLE)	
	ldi r29, hi8(MIX2_TABLE)
	
	/*
	 * AddRoundKey: XOR the next 16 round-key bytes (X+) into the state. Runs
	 * for the initial key whitening and after every round. T is set only after
	 * the last round, in which case the state is stored and the function returns.
	 */
	/* key whitening */
1:
	.irp row, 0, 1, 2, 3
		.irp col, 0, 1, 2, 3
			ld r16, X+
			eor ST\row\col, r16
		.endr
	.endr
	
	brtc 2f

exit:
	pop r31
	pop r30
	.irp row, 0, 1, 2, 3
			.irp col, 0, 1, 2, 3
			st Z+, ST\row\col
		.endr
	.endr
	pop r29
	pop r28
	pop_range 2, 17
	clr r1			/* r1 held state byte ST01 */
	ret

2:	
	/* CTR = rounds left; when it reaches 0 the last round (label 4) runs. */
	dec CTR
	brne 3f
	breq 4f

	/* encryption loop */ 
	/* for last round */
	/*
	 * Last round: SubBytes + ShiftRows only (SBOX_TABLE lookups through Z),
	 * then set T so that the AddRoundKey at label 1 stores and returns.
	 */
4:
	mov r30, ST00
	ld ST00, Z
	mov r30, ST10
	ld ST10, Z
	mov r30, ST20
	ld ST20, Z
	mov r30, ST30
	ld ST30, Z

	mov r30, ST01
	ld T0, Z
	mov r30, ST11
	ld ST01, Z
	mov r30, ST21
	ld ST11, Z
	mov r30, ST31
	ld ST21, Z
	mov ST31, T0

	mov r30, ST02
	ld T0, Z
	mov r30, ST12
	ld T1, Z
	mov r30, ST22
	ld ST02, Z
	mov r30, ST32
	ld ST12, Z
	mov ST22, T0
	mov ST32, T1

	mov r30, ST03
	ld T0, Z
	mov r30, ST33
	ld  ST03, Z
	mov r30, ST23
	ld ST33, Z
	mov r30, ST13
	ld ST23, Z
	mov ST13, T0
		
	set
	/* mixcols (or rows in our case) */
	rjmp 1b

3:
	/* encryption loop */ 
	/* Shift Row and Subbyte , Mixcolumns */
	/*
	 * Rounds 1..Nr-1: SubBytes, ShiftRows and MixColumns for one output column
	 * at a time. For an input byte x the code loads S(x) through Z (SBOX_TABLE)
	 * and 2*S(x) through Y (MIX2_TABLE); 3*S(x) is S(x) ^ 2*S(x). Output column
	 * c uses the bytes ShiftRows moves into it: ST(c,0), ST(c+1,1), ST(c+2,2),
	 * ST(c+3,3), indices mod 4. The "a, b, c, d done" notes give the MixColumns
	 * coefficients that input byte contributes to output rows 0..3. Results are
	 * written back once the input bytes they overwrite are no longer needed.
	 */
	//! column 1 start
	mov r30, ST00 
	ld  M1, Z 
	mov M2, M1
	mov M3, M2 
	mov r28, ST00
	ld  M0, Y
	eor M3, M0 ; 2, 1, 1, 3 done

	mov r30, ST11
	ld  T0, Z
	eor M0, T0
	eor M2, T0
	eor M3, T0 
	mov r28, ST11
	ld  T0, Y
	eor M0, T0
	eor M1, T0 ;3, 2, 1, 1 done

	mov r30, ST22
	ld  T0, Z
	eor M0, T0
	eor M1, T0
	eor M3, T0
	mov r28, ST22
	ld  T0, Y
	eor M1, T0
	eor M2, T0 ;1, 3, 2, 1 done

	mov r30, ST33
	ld  T0, Z
	eor M0, T0
	eor M1, T0
	eor M2, T0 
	mov r28, ST33
	ld  T0, Y
	eor M2, T0
	eor M3, T0 ;1, 1, 3, 2 done

	mov ST00, M0
	//! column 1 done

	//! column 2 start
	mov r30, ST10 
	ld  T1, Z 
	mov T2, T1
	mov T3, T2 
	mov r28, ST10
	ld  T0, Y
	eor T3, T0 ; 2, 1, 1, 3 done

	mov r30, ST21
	ld  M0, Z
	eor T0, M0
	eor T2, M0
	eor T3, M0 
	mov r28, ST21
	ld  M0, Y
	eor T0, M0
	eor T1, M0 ;3, 2, 1, 1 done

	mov r30, ST32
	ld  M0, Z
	eor T0, M0
	eor T1, M0
	eor T3, M0 
	mov r28, ST32
	ld  M0, Y
	eor T1, M0
	eor T2, M0 ;1, 3, 2, 1 done

	mov r30, ST03
	ld  M0, Z
	eor T0, M0
	eor T1, M0
	eor T2, M0 
	mov r28, ST03
	ld  M0, Y
	eor T2, M0
	eor T3, M0 ;1, 1, 3, 2 done

	mov ST10, T0
	mov ST11, T1
	mov ST03, M3
	//! column 2 done

	//! column 3 start
	mov r30, ST20 
	ld  T0, Z 
	mov T1, T0
	mov M3, T1 
	mov r28, ST20
	ld  M0, Y
	eor M3, M0 ; 2, 1, 1, 3 done

	mov r30, ST31
	ld  r25, Z
	eor M0, r25
	eor T1, r25
	eor M3, r25
	mov r28, ST31
	ld  r25, Y
	eor M0, r25
	eor T0, r25 ;3, 2, 1, 1 done

	mov r30, ST02
	ld  r25, Z
	eor M0, r25
	eor T0, r25
	eor M3, r25
	mov r28, ST02
	ld  r25, Y
	eor T0, r25
	eor T1, r25;1, 3, 2, 1 done

	mov r30, ST13
	ld  r25, Z
	eor M0, r25
	eor T0, r25
	eor T1, r25 
	mov r28, ST13
	ld  r25, Y
	eor T1, r25
	eor M3, r25 ;1, 1, 3, 2 done

	mov ST20, M0
	mov ST21, T0
	mov ST22, T1
	mov ST13, T3
	//! column 3 done



	//! column 4 start
	mov r30, ST30 
	ld  T1, Z 
	mov T3, T1
	mov r25, T3 
	mov r28, ST30
	ld  T0, Y
	eor r25, T0 ; 2, 1, 1, 3 done

	mov r30, ST01
	ld  M0, Z
	eor T0, M0
	eor T3, M0
	eor r25, M0 
	mov r28, ST01
	ld  M0, Y
	eor T0, M0
	eor T1, M0 ;3, 2, 1, 1 done

	mov r30, ST12
	ld  M0, Z
	eor T0, M0
	eor T1, M0
	eor r25, M0 
	mov r28, ST12
	ld  M0, Y
	eor T1, M0
	eor T3, M0 ;1, 3, 2, 1 done

	mov r30, ST23
	ld  M0, Z
	eor T0, M0
	eor T1, M0
	eor T3, M0 
	mov r28, ST23
	ld  M0, Y
	eor T3, M0
	eor r25, M0 ;1, 1, 3, 2 done

	mov ST30, T0
	mov ST31, T1
	mov ST32, T3
	mov ST33, r25
	mov ST01, M1
	mov ST02, M2
	mov ST12, T2
	mov ST23, M3
	//! column 4 done

	/* add key*/
	rjmp 1b
	
