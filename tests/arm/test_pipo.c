/*
 * PIPO-64/128 known-answer test for "PIPO on embedded device/32-bit ARM
 * Cortex-M4" (__PIPO), run on qemu-system-arm -M mps2-an386 with semihosting.
 * Build with -DVER=1 or -DVER=2.
 *
 * Text blocks are big-endian bytes; r1 points to 14 precomputed round keys
 * (pipo_layout.h). PIPO_ver2 gets four blocks: vector v in lane L and other
 * plaintexts in the remaining lanes.
 */
#include <stdint.h>
#include <string.h>
#include "pipo_vectors.h"
#include "pipo_layout.h"

void sh_puts(const char *s);
extern void __PIPO(uint8_t *text, const uint8_t *rk);
extern void call_probe(void *fn, void *a0, void *a1, uint32_t *dump);

static char line[96];
static int pos;
static void put(const char *s) { while (*s) line[pos++] = *s++; }
static void puthex(const uint8_t *b, int n)
{
	static const char h[] = "0123456789abcdef";
	for (int i = 0; i < n; i++) { line[pos++] = h[b[i] >> 4]; line[pos++] = h[b[i] & 15]; }
}
static void putd(int v)
{
	char t[8]; int n = 0;
	do t[n++] = '0' + v % 10; while (v /= 10);
	while (n) line[pos++] = t[--n];
}
static void flush(void) { line[pos++] = '\n'; line[pos] = 0; sh_puts(line); pos = 0; }

static uint32_t dump[8];
static int regs_ok(void)
{
	int ok = 1;
	for (int i = 0; i < 8; i++)
		if (dump[i] != 0x5A5A0004u + i) { put(" r"); putd(4 + i); put(" clobbered"); ok = 0; }
	return ok;
}

int main(void)
{
	int pass = 0, fail = 0;
	static uint8_t rk[112];
	for (unsigned v = 0; v < N_PIPO_VECS; v++) {
		pipo_m4_round_keys(pipo_vecs[v].key, rk);
#if VER == 1
		uint8_t buf[8];
		memcpy(buf, pipo_vecs[v].pt, 8);
		call_probe((void *)__PIPO, buf, rk, dump);
		put("vec "); putd(v); put(" ct "); puthex(buf, 8);
		int ok = regs_ok() && memcmp(buf, pipo_vecs[v].ct, 8) == 0;
		put(ok ? "  PASS" : "  FAIL"); flush();
		ok ? pass++ : fail++;
#elif VER == 2
		for (int L = 0; L < 4; L++) {
			uint8_t buf[32];
			for (int b = 0; b < 4; b++)
				memcpy(buf + 8 * b, pipo_vecs[b == L ? v : (v + 1 + b) % N_PIPO_VECS].pt, 8);
			call_probe((void *)__PIPO, buf, rk, dump);
			put("vec "); putd(v); put(" lane "); putd(L);
			int ok = regs_ok() && memcmp(buf + 8 * L, pipo_vecs[v].ct, 8) == 0;
			put(ok ? "  PASS" : "  FAIL"); flush();
			ok ? pass++ : fail++;
		}
#else
#error "build with -DVER=1 or -DVER=2"
#endif
	}
	put("summary: pass="); putd(pass); put(" fail="); putd(fail); flush();
	return fail != 0;
}
