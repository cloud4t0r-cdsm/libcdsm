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
#include <string.h>
#include <ctype.h>
#include <glob.h>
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

    /* R-18 : un second init tant que l'instance vit doit être refusé, sans
       réinitialiser le rwlock ni remplacer les globales. */
    check(cdsm_init("CLEANUPGLOBAL-OTHER", "127.0.0.0/24", port + 10, 4096) == NULL,
          "second cdsm_init sans cleanup refuse");

    /* R-12 : le nom du segment est une empreinte de 64 caractères hexa,
       pas le token. Le motif à 64 '?' ignore les anciens segments
       token-* éventuellement laissés dans /dev/shm. */
    char pattern[128];
    snprintf(pattern, sizeof(pattern),
             "/dev/shm/cdsm_shm_"
             "????????????????????????????????????????????????????????????????"
             "_%d", port);
    glob_t g;
    int grc = glob(pattern, 0, NULL, &g);
    if (grc == 0) {
        check(g.gl_pathc >= 1, "segment SHM au nom empreinte (64 hex) cree");
        int non_hex = 0;
        for (size_t i = 0; i < g.gl_pathc; i++) {
            const char *base = strrchr(g.gl_pathv[i], '/');
            base = base ? base + 1 : g.gl_pathv[i];
            /* "cdsm_shm_" = 9 caractères, puis 64 hex */
            for (int k = 0; k < 64; k++) {
                if (!isxdigit((unsigned char)base[9 + k])) non_hex = 1;
            }
        }
        check(!non_hex, "nom du segment SHM hexadecimal, sans le token (R-12)");
        globfree(&g);
    } else if (grc == GLOB_NOMATCH) {
        check(0, "segment SHM au nom empreinte (64 hex) cree");
    } else {
        printf("  SKIP segment SHM non listable (/dev/shm)\n");
    }

    /* R-20 : cleanup(NULL) sur une instance vivante ne doit ni libérer les
       chaînes ni détruire le rwlock utilisés par les threads. */
    cdsm_cleanup(NULL);
    check(cdsm_get_epoch() != 0, "cleanup(NULL) sur instance vivante laisse l'instance active");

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

    /* R-13/R-18 : un init invalide ne laisse pas le rwlock dans un état
       réinitialisable de travers ; le cycle valide qui suit doit marcher. */
    check(cdsm_init("CLEANUPBAD", "127.0.0.0/24abc", 29660, 4096) == NULL,
          "init avec CIDR invalide refusee (prefixe '24abc')");

    run_cycle("CLEANUPGLOBAL1", 29660, "premier cdsm_init");
    /* Second cycle : sans la remise a NULL, le init suivant ne prend pas
       possession des nouvelles copies token/CIDR (fuite) et le cleanup
       libere des pointeurs perimes. */
    run_cycle("CLEANUPGLOBAL2", 29670, "second cdsm_init apres cleanup");

    /* R-20/R-18 : cleanup(NULL) répété après destruction du rwlock — ne doit
       ni re-détruire le rwlock ni toucher à des chaînes déjà libérées. */
    cdsm_cleanup(NULL);
    cdsm_cleanup(NULL);
    check(1, "double cleanup(NULL) sans crash");

    printf("  ---- %d FAIL ----\n", fails);
    return fails == 0 ? 0 : 1;
}
