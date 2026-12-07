
/*
 * MixColumns_asm_Progm.s
 *
 * Created: 2020-04-08 11:24:35 AM
 *  Author: YoungBeom Kim
 */ 
/*
 * void MixColumns_asm_Progm(u8 *state): AES MixColumns in place with xtime
 * read through LPM from the flash table sbox2 (2*x, AES_fun.c):
 * out0 = 2*(a0 ^ a1) ^ a1 ^ a2 ^ a3, and the same pattern rotated for
 * out1..out3. Z = hi8(sbox2):x, so sbox2 must be 256-byte aligned.
 * Registers: regBackupAdd saves r0, r3-r8, r16, r17, r28-r31; r2 is
 * overwritten and not saved (r2 is call-saved in the avr-gcc ABI).
 */

 #include "AVR_macro.s"

 .global MixColumns_asm_Progm
MixColumns_asm_Progm:

	regBackupAdd
	movw r26,	r24 ; X
	movw r28,	r24 ; Y
	ldi  r16,	4
	ldi  r17,	0x1b

	ldi  r30,	lo8(sbox2);!!!!!!!!!!!!!!!!
	ldi  r31,	hi8(sbox2);!!!!!!!!!!!!!!!!

loop:
	;2 3 1 1 
	ld r2,		Y+	;3
	ld r4,		Y+	;1
	ld r5,		Y+	;1
	ld r6,		Y+	;2

	mov r0,		r2
	eor r0,		r4
	mov r30,	r0
	lpm r0,		Z
	eor r0,		r4
	eor r0,		r5
	eor r0,		r6
	st  X+,		r0 ; -------------------[0]

	; 1 2 3 1 
	mov r0,		r4
	eor r0,		r5
	mov r30,	r0
	lpm r0,		Z
	eor r0,		r2
	eor r0,		r5
	eor r0,		r6
	st  X+,		r0  ; -------------------[1]


	; 1 1 2 3 
	mov r0,		r5
	eor r0,		r6
	mov r30,	r0
	lpm r0,		Z
	eor r0,		r2
	eor r0,		r4
	eor r0,		r6
	st  X+,		r0  ; -------------------[2]

	; 3 1 1 2 
	mov r0,		r6
	eor r0,		r2
	mov r30,	r0
	lpm r0,		Z
	eor r0,		r2
	eor r0,		r4
	eor r0,		r5
	st  X+,		r0 ; -------------------[3]
	dec r16
	brne loop

	regRetriveveAdd
	ret


