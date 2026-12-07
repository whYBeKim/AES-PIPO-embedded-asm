/*
 * void probe_call(void *fn, void *a, void *b)
 *
 * Calls fn(a, b) with marker values in the avr-gcc call-saved registers
 * (r2-r17, r28, r29) and r1 = 0, copies r0-r31 to regdump[] right after fn
 * returns, then restores the caller's registers and clears r1. The test
 * compares regdump[] with the markers to check the calling convention.
 */
#include <avr/io.h>

	.section .bss
	.global regdump
regdump:
	.skip 32

	.text
	.global probe_call
probe_call:
	.irp r, 2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,28,29
	push r\r
	.endr
	movw r30, r24		/* Z = fn (word address) */
	movw r24, r22		/* first argument */
	movw r22, r20		/* second argument */
	.irp r, 2,3,4,5,6,7,8,9,10,11,12,13,14,15
	ldi r16, 0xA0 + \r
	mov r\r, r16
	.endr
	ldi r16, 0xB0
	ldi r17, 0xB1
	ldi r28, 0xBC
	ldi r29, 0xBD
	clr r1
	icall
	.irp r, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
	sts regdump + \r, r\r
	.endr
	.irp r, 29,28,17,16,15,14,13,12,11,10,9,8,7,6,5,4,3,2
	pop r\r
	.endr
	clr r1
	ret
