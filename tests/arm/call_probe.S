/*
 * void call_probe(void *fn, void *a0, void *a1, uint32_t dump[8])
 *
 * Calls fn(a0, a1) with marker values in the AAPCS callee-saved registers
 * r4-r11, stores r4-r11 into dump[] after fn returns, then restores them.
 */
	.syntax unified
	.cpu cortex-m4
	.thumb
	.text
	.global call_probe
	.type call_probe, %function
	.thumb_func
call_probe:
	push {r4-r11, lr}
	push {r3}
	mov r12, r0
	mov r0, r1
	mov r1, r2
	.irp n, 4,5,6,7,8,9,10,11
	ldr r\n, =0x5A5A0000 + \n
	.endr
	blx r12
	pop {r3}
	.irp n, 4,5,6,7,8,9,10,11
	str r\n, [r3, #4*(\n-4)]
	.endr
	pop {r4-r11, pc}
	.ltorg
