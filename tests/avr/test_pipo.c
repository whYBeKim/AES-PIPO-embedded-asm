/*
 * PIPO-64/128 known-answer test for "PIPO on embedded device/8-bit AVR"
 * (PIPO_enc) on simavr: plaintext and key as big-endian bytes, ciphertext
 * expected big-endian in the plaintext buffer, call-saved registers unchanged.
 */
#include <stdint.h>
#include <string.h>
#define PIPO_VEC_QUAL __flash
#include "avr_console.h"
#include "pipo_vectors.h"

extern void PIPO_enc(uint8_t *p, uint8_t *m);
static uint8_t p[8], m[16], ct[8];

int main(void)
{
	uint16_t pass = 0, fail = 0;
	for (uint8_t v = 0; v < N_PIPO_VECS; v++) {
		uint8_t ok = 1;
		for (uint8_t i = 0; i < 16; i++) m[i] = pipo_vecs[v].key[i];
		for (uint8_t i = 0; i < 8; i++) { p[i] = pipo_vecs[v].pt[i]; ct[i] = pipo_vecs[v].ct[i]; }
		probe_call((void *)PIPO_enc, p, m);
		SAY("vec "); putdec(v); SAY(" ct "); puthex(p, 8);
		if (report_regs()) ok = 0;
		if (memcmp(p, ct, 8)) ok = 0;
		if (ok) { pass++; SAY("  PASS\n"); } else { fail++; SAY("  FAIL\n"); }
	}
	summary(pass, fail);
	halt();
}
