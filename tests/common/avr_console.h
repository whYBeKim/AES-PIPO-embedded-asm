/*
 * simavr helpers for the AVR tests: console output through GPIOR0 (simavr
 * prints a line when it sees '\r'), halting the simulation, and the register
 * probe from avr_call_probe.S.
 */
#ifndef AVR_CONSOLE_H_
#define AVR_CONSOLE_H_

#include <stdint.h>
#include <avr/io.h>
#include <avr/interrupt.h>
#include <avr/sleep.h>
#include "simavr/avr/avr_mcu_section.h"

#ifndef SIM_MCU
#define SIM_MCU "atmega328p"
#endif
AVR_MCU(16000000, SIM_MCU);
AVR_MCU_SIMAVR_CONSOLE(&GPIOR0);

#define PS(s) puts_((const __flash char *)(s))
#define SAY(str) do { static const __flash char s_[] = str; PS(s_); } while (0)

static void putc_(char c) { GPIOR0 = (c == '\n') ? '\r' : c; }
static void puts_(const __flash char *s) { while (*s) putc_(*s++); }
static void puthex(const uint8_t *b, uint8_t n)
{
	static const __flash char h[] = "0123456789abcdef";
	for (uint8_t i = 0; i < n; i++) { putc_(h[b[i] >> 4]); putc_(h[b[i] & 15]); }
}
static void putdec(uint16_t v)
{
	char t[6]; uint8_t n = 0;
	do t[n++] = '0' + v % 10; while (v /= 10);
	while (n) putc_(t[--n]);
}
static void halt(void) { cli(); sleep_cpu(); for (;;) ; }

/* avr_call_probe.S */
extern uint8_t regdump[32];
extern void probe_call(void *fn, void *a, void *b);

/* Prints the avr-gcc call-saved registers (r2-r17, r28, r29) and r1 that the
   last probed call changed; returns how many. */
static uint8_t report_regs(void)
{
	uint8_t bad = 0;
	SAY(" clobbered:");
	if (regdump[1] != 0) { SAY(" r1"); bad++; }
	for (uint8_t r = 2; r < 30; r++) {
		if (r > 17 && r < 28) continue;
		uint8_t want = r < 16 ? 0xA0 + r : r == 16 ? 0xB0 : r == 17 ? 0xB1 : r == 28 ? 0xBC : 0xBD;
		if (regdump[r] != want) { putc_(' '); putc_('r'); putdec(r); bad++; }
	}
	if (!bad) SAY(" none");
	putc_('\n');
	return bad;
}

static void summary(uint16_t pass, uint16_t fail)
{
	SAY("summary: pass="); putdec(pass); SAY(" fail="); putdec(fail); putc_('\n');
}

#endif
