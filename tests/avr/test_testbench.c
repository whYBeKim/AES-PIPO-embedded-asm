/*
 * Test for "AES on AVR/AES_8bit_asm_Test" on simavr (ATmega1284P: it has the
 * GPIOR0 console register and the 4 KB of EEPROM the FACE-Light table needs).
 *
 * - AES_encrypt, AES_encrypt_asm and AES_encrypt_asm_Progm on the AES-128
 *   vectors;
 * - the assembly routines must not change call-saved registers;
 * - CRYPTO_ctr128_encrypt_FACE_Light and CRYPTO_ctr128_encrypt must both give
 *   the AES-128-CTR result computed by gen_aes.py (one block, counter 0).
 */
#include <stdint.h>
#include "AES_header.h"
#define SIM_MCU "atmega1284p"
#include "avr_console.h"
#include "aes_vectors.h"

EEMEM u8 LUT[4][4][256];
static u8 in[16 * BLOCKSIZE], out[16 * BLOCKSIZE], key[16], st[16], cnt[16];

static uint8_t same(const u8 *a, const __flash uint8_t *b, uint8_t n)
{
	for (uint8_t i = 0; i < n; i++) if (a[i] != b[i]) return 0;
	return 1;
}

int main(void)
{
	uint16_t pass = 0, fail = 0;
	void (*fns[3])(u8 *, u8 *, u8 *) = { AES_encrypt, AES_encrypt_asm, AES_encrypt_asm_Progm };

	for (uint8_t f = 0; f < 3; f++)
		for (uint8_t v = 0; v < N_AES_VECS; v++) {
			if (aes_vecs[v].klen != 16) continue;
			for (uint8_t i = 0; i < 16; i++) { in[i] = aes_vecs[v].pt[i]; key[i] = aes_vecs[v].key[i]; }
			fns[f](in, out, key);
			uint8_t ok = same(out, aes_vecs[v].ct, 16);
			ok ? pass++ : fail++;
			SAY("AES_encrypt variant "); putdec(f); SAY(" vec "); putdec(v);
			if (ok) SAY(" PASS\n"); else SAY(" FAIL\n");
		}

	void *asm_fns[4] = { (void *)MixColumns_asm, (void *)MixColumns_asm_Progm,
	                     (void *)Subbyte_ShiftRows_asm, (void *)Count_Addition_Asm };
	for (uint8_t f = 0; f < 4; f++) {
		probe_call(asm_fns[f], st, 0);
		SAY("asm routine "); putdec(f);
		if (report_regs()) fail++; else pass++;
	}

	for (uint8_t i = 0; i < 16; i++) key[i] = i;
	for (uint8_t i = 0; i < 16 * BLOCKSIZE; i++) in[i] = 0x30 + i;
	Make_LUT_Face_Light(LUT, key, cnt);
	CRYPTO_ctr128_encrypt_FACE_Light(in, out, LUT, 16 * BLOCKSIZE, key, cnt);
	SAY("FACE-Light CTR "); puthex(out, 16);
	if (same(out, ctr_test_expected, 16)) { pass++; SAY(" PASS\n"); } else { fail++; SAY(" FAIL\n"); }
	CRYPTO_ctr128_encrypt(in, out, 16 * BLOCKSIZE, key, cnt);
	SAY("plain CTR      "); puthex(out, 16);
	if (same(out, ctr_test_expected, 16)) { pass++; SAY(" PASS\n"); } else { fail++; SAY(" FAIL\n"); }

	summary(pass, fail);
	halt();
}
