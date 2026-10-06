/* test_init_args — validation des arguments de cdsm_init.
 *
 * cdsm_init doit refuser token NULL/vide/trop long et CIDR NULL/vide AVANT
 * de toucher aux interfaces. Le CIDR NULL partait dans
 * find_local_ip_in_network_cidr -> strncpy(dst, NULL) -> SEGV (reproduit).
 * Chaque appel invalide doit retourner NULL proprement, sans crash.
 */
#include <stdio.h>
#include <string.h>
#include "cdsm_common.h"

extern cdsm_shm_info_t *cdsm_init(const char *, const char *, int, size_t);

static int fails = 0;

static void expect_refuse(const char *tok, const char *cidr, const char *label) {
    cdsm_shm_info_t *h = cdsm_init(tok, cidr, 9850, 64);
    if (h) {
        printf("  FAIL %s : cdsm_init a retourne un handle\n", label);
        fails++;
    } else {
        printf("  PASS %s\n", label);
    }
}

int main(void) {
    char big[300];
    memset(big, 'A', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';

    expect_refuse(NULL, "127.0.0.0/8", "token NULL");
    expect_refuse("",    "127.0.0.0/8", "token vide");
    expect_refuse(big,   "127.0.0.0/8", "token trop long (> CDSM_TOKEN_MAXLEN)");
    expect_refuse("INITARGS", NULL,     "cidr NULL");
    expect_refuse("INITARGS", "",       "cidr vide");

    printf("test_init_args : %d FAIL\n", fails);
    return fails ? 1 : 0;
}
