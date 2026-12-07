/*
 * AES known-answer test for "AES on AVR/AES_8bit Asm_fast" on simavr.
 * Build with exactly one of -DVARIANT_FAST (aes_enc-asm.s),
 * -DVARIANT_ORIGIN (Avr_crypto_lib.S) or -DVARIANT_NOBR128/192/256
 * (aes*_enc_nobr.s); aes_keyschedule-asm.s is linked in every case.
 *
 * Per vector: the key schedule must match FIPS-197 KeyExpansion, the
 * ciphertext must match, and neither call may change a call-saved register.
 * The nobr variants get bytes 0..13 of the block pre-XORed with round key 0
 * (their documented precondition); without it the output must differ.
 */
#include <stdint.h>
#include <string.h>
#include "avr_console.h"
#include "aes_vectors.h"

extern void aes128_init(const void *, void *), aes192_init(const void *, void *), aes256_init(const void *, void *);
extern void aes128_enc(void *, void *), aes192_enc(void *, void *), aes256_enc(void *, void *);
extern void aes128_enc_origin(void *, void *), aes192_enc_origin(void *, void *), aes256_enc_origin(void *, void *);
extern void aes128_enc_nobr(void *, void *), aes192_enc_nobr(void *, void *), aes256_enc_nobr(void *, void *);

#if defined(VARIANT_NOBR128)
#define ONLY_KEYLEN 16
#elif defined(VARIANT_NOBR192)
#define ONLY_KEYLEN 24
#elif defined(VARIANT_NOBR256)
#define ONLY_KEYLEN 32
#endif

static uint8_t ctx[15 * 16], buf[16], key[32], rk[240], pt[16], ct[16];

static void *enc_for(uint8_t kl)
{
#if defined(VARIANT_FAST)
	return kl == 16 ? (void *)aes128_enc : kl == 24 ? (void *)aes192_enc : (void *)aes256_enc;
#elif defined(VARIANT_ORIGIN)
	return kl == 16 ? (void *)aes128_enc_origin : kl == 24 ? (void *)aes192_enc_origin : (void *)aes256_enc_origin;
#elif defined(VARIANT_NOBR128)
	(void)kl; return (void *)aes128_enc_nobr;
#elif defined(VARIANT_NOBR192)
	(void)kl; return (void *)aes192_enc_nobr;
#elif defined(VARIANT_NOBR256)
	(void)kl; return (void *)aes256_enc_nobr;
#else
#error "define one VARIANT_*"
#endif
}

int main(void)
{
	uint16_t pass = 0, fail = 0;
	for (uint8_t v = 0; v < N_AES_VECS; v++) {
		uint8_t kl = aes_vecs[v].klen, nr = kl / 4 + 6, ok = 1;
#ifdef ONLY_KEYLEN
		if (kl != ONLY_KEYLEN) continue;
#endif
		for (uint8_t i = 0; i < 32; i++) key[i] = aes_vecs[v].key[i];
		for (uint8_t i = 0; i < 16; i++) { pt[i] = aes_vecs[v].pt[i]; ct[i] = aes_vecs[v].ct[i]; }
		for (uint16_t i = 0; i < 240; i++) rk[i] = aes_vecs[v].rk[i];

		SAY("vec "); putdec(v); SAY(" AES-"); putdec(kl * 8); putc_('\n');
		memset(ctx, 0, sizeof ctx);
		probe_call(kl == 16 ? (void *)aes128_init : kl == 24 ? (void *)aes192_init : (void *)aes256_init, key, ctx);
		SAY("  init   "); if (report_regs()) ok = 0;
		if (memcmp(ctx, rk, 16 * (nr + 1))) { SAY("  key schedule MISMATCH\n"); ok = 0; }

		memcpy(buf, pt, 16);
#ifdef ONLY_KEYLEN
		for (uint8_t i = 0; i < 14; i++) buf[i] ^= rk[i];
#endif
		probe_call(enc_for(kl), buf, ctx);
		SAY("  enc    "); if (report_regs()) ok = 0;
		SAY("  ct "); puthex(buf, 16); putc_('\n');
		if (memcmp(buf, ct, 16)) ok = 0;
#ifdef ONLY_KEYLEN
		memcpy(buf, pt, 16);	/* control: without the pre-XOR the result is not AES */
		probe_call(enc_for(kl), buf, ctx);
		if (!memcmp(buf, ct, 16)) { SAY("  control without pre-XOR matched AES\n"); ok = 0; }
#endif
		if (ok) { pass++; SAY("  PASS\n"); } else { fail++; SAY("  FAIL\n"); }
	}
	summary(pass, fail);
	halt();
}
