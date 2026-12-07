/*
 * Key layouts expected by the 32-bit PIPO-64/128 code. The test vectors hold
 * the 128-bit key as big-endian bytes; K[0] below is its least significant
 * 32-bit word (MASTER_KEY[0] in the PIPO reference code).
 */
#ifndef PIPO_LAYOUT_H_
#define PIPO_LAYOUT_H_

#include <stdint.h>
#include <string.h>

static void key_words(const uint8_t key_be[16], uint32_t K[4])
{
	for (int w = 0; w < 4; w++)
		K[w] = (uint32_t)key_be[15 - 4 * w] | (uint32_t)key_be[14 - 4 * w] << 8 |
		       (uint32_t)key_be[13 - 4 * w] << 16 | (uint32_t)key_be[12 - 4 * w] << 24;
}

static void put_le32(uint8_t *p, uint32_t w)
{
	p[0] = (uint8_t)w; p[1] = (uint8_t)(w >> 8); p[2] = (uint8_t)(w >> 16); p[3] = (uint8_t)(w >> 24);
}

/* RISC-V enc_round key: little-endian words {K1, K0, K3, K2}. */
static void pipo_rv_key(const uint8_t key_be[16], uint8_t out[16])
{
	uint32_t K[4];
	key_words(key_be, K);
	put_le32(out, K[1]); put_le32(out + 4, K[0]); put_le32(out + 8, K[3]); put_le32(out + 12, K[2]);
}

/* Cortex-M4 __PIPO round keys: 14 x {high word, low word}, little-endian,
   round r = key half r % 2 with r XORed into its lowest byte. */
static void pipo_m4_round_keys(const uint8_t key_be[16], uint8_t out[112])
{
	uint8_t k[16];
	pipo_rv_key(key_be, k);
	for (int r = 0; r < 14; r++) {
		memcpy(out + 8 * r, k + 8 * (r % 2), 8);
		out[8 * r + 4] ^= (uint8_t)r;
	}
}

#endif
