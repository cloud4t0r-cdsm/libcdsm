/* test_init_args — validation des arguments de cdsm_init.
 *
 * cdsm_init doit refuser token NULL/vide/trop long, CIDR NULL/vide, port
 * hors [1,65533] et shm_size nul ou > CDSM_MAX_PLAIN_SIZE AVANT de toucher
 * aux interfaces ou d'étirer le token. Le CIDR NULL partait dans
 * find_local_ip_in_network_cidr -> strncpy(dst, NULL) -> SEGV (reproduit).
 * Chaque appel invalide doit retourner NULL proprement, sans crash.
 */
#include <stdio.h>
#include <string.h>
#include "cdsm_common.h"

extern cdsm_shm_info_t *cdsm_init(const char *, const char *, int, size_t);

static int fails = 0;

static void expect_refuse_ex(const char *tok, const char *cidr, int port,
                             size_t size, const char *label) {
    cdsm_shm_info_t *h = cdsm_init(tok, cidr, port, size);
    if (h) {
        printf("  FAIL %s : cdsm_init a retourne un handle\n", label);
        fails++;
    } else {
        printf("  PASS %s\n", label);
    }
}

static void expect_refuse(const char *tok, const char *cidr, const char *label) {
    expect_refuse_ex(tok, cidr, 9850, 64, label);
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
    expect_refuse("INITARGS", "127.0.0.0/24abc", "cidr avec prefixe parasite (R-13)");
    expect_refuse("INITARGS", "999.0.0.0/24",    "cidr non IPv4 (R-13)");

    /* R-7 : port +1 / +2 doivent tenir dans 16 bits. */
    expect_refuse_ex("INITARGS", "127.0.0.0/8", 0,     64, "port 0 refuse");
    expect_refuse_ex("INITARGS", "127.0.0.0/8", -1,    64, "port negatif refuse");
    expect_refuse_ex("INITARGS", "127.0.0.0/8", 65534, 64, "port 65534 refuse (port+2 deborde)");
    expect_refuse_ex("INITARGS", "127.0.0.0/8", 65535, 64, "port 65535 refuse (port+1 deborde)");

    /* R-8 : taille SHM nulle ou au-dela de la limite crypto. */
    expect_refuse_ex("INITARGS", "127.0.0.0/8", 9850, 0, "shm_size nul refuse");
    expect_refuse_ex("INITARGS", "127.0.0.0/8", 9850,
                     (size_t)(CDSM_MAX_PLAIN_SIZE + 1),
                     "shm_size > CDSM_MAX_PLAIN_SIZE refuse");

    printf("test_init_args : %d FAIL\n", fails);
    return fails ? 1 : 0;
}
