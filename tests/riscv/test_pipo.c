/*
 * PIPO-64/128 known-answer test for "PIPO on embedded device/32-bit RISC-V"
 * (enc_round), run with qemu-riscv32 user mode. Build with -DVER=1 or -DVER=2.
 *
 * Text blocks are big-endian bytes; the key uses the {K1, K0, K3, K2} word
 * layout (pipo_layout.h). PIPO_ver2 gets four blocks: vector v in lane L and
 * other plaintexts in the remaining lanes, so each lane is checked against the
 * reference ciphertext and must come back at the same position.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "pipo_vectors.h"
#include "pipo_layout.h"

extern void enc_round(uint8_t *text, uint8_t *key);
extern void call_probe(void *fn, void *a0, void *a1, uint32_t *dump);
static uint32_t dump[12];

static int sregs_ok(void)
{
	int bad = 0;
	for (int i = 0; i < 12; i++)
		if (dump[i] != 0x5A5A0000u + i) { printf(" s%d clobbered", i); bad = 1; }
	return !bad;
}

int main(void)
{
	int pass = 0, fail = 0;
	for (unsigned v = 0; v < N_PIPO_VECS; v++) {
		uint8_t key[16];
		pipo_rv_key(pipo_vecs[v].key, key);
#if VER == 1
		uint8_t buf[8];
		memcpy(buf, pipo_vecs[v].pt, 8);
		call_probe((void *)enc_round, buf, key, dump);
		printf("vec %u ct ", v);
		for (int i = 0; i < 8; i++) printf("%02x", buf[i]);
		int ok = sregs_ok() && memcmp(buf, pipo_vecs[v].ct, 8) == 0;
		puts(ok ? "  PASS" : "  FAIL");
		ok ? pass++ : fail++;
#elif VER == 2
		for (int L = 0; L < 4; L++) {
			uint8_t buf[32];
			for (int b = 0; b < 4; b++)
				memcpy(buf + 8 * b, pipo_vecs[b == L ? v : (v + 1 + b) % N_PIPO_VECS].pt, 8);
			call_probe((void *)enc_round, buf, key, dump);
			printf("vec %u lane %d", v, L);
			int ok = sregs_ok() && memcmp(buf + 8 * L, pipo_vecs[v].ct, 8) == 0;
			puts(ok ? "  PASS" : "  FAIL");
			ok ? pass++ : fail++;
		}
#else
#error "build with -DVER=1 or -DVER=2"
#endif
	}
	printf("summary: pass=%d fail=%d\n", pass, fail);
	return fail != 0;
}
