/*
 * void call_probe(void *fn, void *a0, void *a1, uint32_t dump[12])
 *
 * Calls fn(a0, a1) with marker values in s0-s11, stores s0-s11 into dump[]
 * right after fn returns, then restores the caller's s-registers. A wrong
 * stack pointer on return would also break the restore here.
 */
	.text
	.globl call_probe
call_probe:
	addi sp, sp, -64
	sw ra, 0(sp)
	sw a3, 52(sp)
	.irp n, 0,1,2,3,4,5,6,7,8,9,10,11
	sw s\n, 4+4*\n(sp)
	li s\n, 0x5A5A0000 + \n
	.endr
	mv t2, a0
	mv a0, a1
	mv a1, a2
	jalr ra, 0(t2)
	lw t0, 52(sp)
	.irp n, 0,1,2,3,4,5,6,7,8,9,10,11
	sw s\n, 4*\n(t0)
	lw s\n, 4+4*\n(sp)
	.endr
	lw ra, 0(sp)
	addi sp, sp, 64
	ret
