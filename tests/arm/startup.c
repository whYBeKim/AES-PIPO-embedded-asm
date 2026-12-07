/*
 * Minimal startup for qemu-system-arm -M mps2-an386 (Cortex-M4): vector table,
 * .data/.bss setup, and semihosting SYS_WRITE0 / SYS_EXIT for output and the
 * exit status (main() == 0 -> success).
 */
#include <stdint.h>
extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss, _estack;
extern int main(void);
static void semi(int op, const void *arg) { register int r0 __asm__("r0") = op; register const void *r1 __asm__("r1") = arg; __asm__ volatile("bkpt 0xab" : "+r"(r0) : "r"(r1) : "memory"); }
void sh_puts(const char *s) { semi(0x04, s); }                 /* SYS_WRITE0 */
void sh_exit(int code) { semi(0x18, (const void *)(code == 0 ? 0x20026 : 0x20024)); for (;;) ; } /* SYS_EXIT */
void Reset_Handler(void) {
  uint32_t *s = &_sidata, *d = &_sdata; while (d < &_edata) *d++ = *s++;
  for (d = &_sbss; d < &_ebss; ) *d++ = 0;
  sh_exit(main());
}
void Default_Handler(void) { sh_puts("fault\n"); sh_exit(2); }
__attribute__((section(".vectors"), used)) const void *vectors[16] = {
  &_estack, Reset_Handler, Default_Handler, Default_Handler, Default_Handler, Default_Handler, Default_Handler };
