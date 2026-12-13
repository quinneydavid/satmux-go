// Linux smoke test of the C interface: a bad config is refused with a message; nothing crashes.
#include <stdio.h>
#include <string.h>
#include "libsatmuxawg.h"
static void out(void *ctx, const uint8_t *p, size_t n) { (void)ctx; (void)p; (void)n; }
int main(void) {
	char *err = NULL;
	int h = awg_start("[Interface]\nAddress = 192.0.2.2/32\n", out, NULL, NULL, &err);
	if (h != 0 || err == NULL || strstr(err, "PrivateKey") == NULL) { printf("FAIL h=%d err=%s\n", h, err ? err : "(null)"); return 1; }
	printf("PASS bad config refused: %s\n", err);
	awg_free(err);
	return 0;
}
