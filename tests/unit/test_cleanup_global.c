/* test_cleanup_global.c — R-1 : cdsm_cleanup() ne laisse pas de globale
 * pendante et un second cdsm_init() après cleanup reste sain.
 *
 * Avant le correctif, cdsm_current_instance pointait encore sur la structure
 * libérée : cdsm_get_epoch() et cdsm_enqueue_pending_init() après cleanup
 * déréférençaient de la mémoire libérée, et le second init ne reprenait pas
 * possession des copies token/CIDR (fuite). L'assertion `get_epoch() == 0`
 * échoue aussi sans ASan, car la mémoire libérée contient encore l'epoch
 * précédente.
 *
 * C'est un vrai cdsm_init : loopback /24, scan borné, ports dédiés.
 */
#include <stdio.h>
#include <stdlib.h>
#include "cdsm_common.h"

extern cdsm_shm_info_t *cdsm_init(const char *, const char *, int, size_t);
extern void cdsm_cleanup(cdsm_shm_info_t *);

static int fails = 0;

static void check(int cond, const char *label) {
    if (cond) printf("  PASS %s\n", label);
    else { fails++; printf("  FAIL %s\n", label); }
}

static void run_cycle(const char *token, int port, const char *label) {
    cdsm_shm_info_t *h = cdsm_init(token, "127.0.0.0/24", port, 4096);
    check(h != NULL, label);
    if (!h) return;

    cdsm_cleanup(h);

    /* R-1 : plus aucune instance active. */
    check(cdsm_get_epoch() == 0, "cleanup : cdsm_get_epoch() rend 0 sans UAF");
    cdsm_enqueue_pending_init("127.0.0.2");  /* no-op sûr, pas de UAF */
    check(1, "cleanup : cdsm_enqueue_pending_init() sans instance ne crash pas");
}

int main(void) {
    /* Borner le scan et l'attente : loopback seul, refus immédiats. */
    setenv("CDSM_INIT_TIMEOUT_MS", "5000", 1);
    setenv("CDSM_SCAN_WORKERS", "16", 1);
    setenv("CDSM_CONNECT_TIMEOUT_MS", "200", 1);
    setenv("CDSM_SCAN_MAX_HOSTS", "1024", 1);

    printf("test_cleanup_global : init/cleanup/init (R-1)\n");

    run_cycle("CLEANUPGLOBAL1", 29660, "premier cdsm_init");
    /* Second cycle : sans la remise a NULL, le init suivant ne prend pas
       possession des nouvelles copies token/CIDR (fuite) et le cleanup
       libere des pointeurs perimes. */
    run_cycle("CLEANUPGLOBAL2", 29670, "second cdsm_init apres cleanup");

    printf("  ---- %d FAIL ----\n", fails);
    return fails == 0 ? 0 : 1;
}
