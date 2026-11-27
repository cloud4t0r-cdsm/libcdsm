/* test_token_liveness.c — R-3 : un nœud bloqué en attente du jeton doit
 * ré-évaluer l'élection et se réattribuer le jeton quand il devient l'IP
 * minimale (mort du détenteur, scan qui purge l'ancien min).
 *
 * Avant le correctif, wait_passive_for_token() bouclait sans jamais rappeler
 * elect_initial_token_holder() : le nœud restait bloqué à vie. Le test place
 * l'IP locale (127.0.0.1) derrière un pair lexicographiquement plus petit
 * (10.0.0.0), lance wait_for_jeton() dans le thread principal, puis un thread
 * auxiliaire retire ce pair après 300 ms. Avec le correctif, la ré-évaluation
 * périodique (1 s) élit l'IP locale ; sans lui, alarm(5) tue le test.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include "cdsm_common.h"

extern void wait_for_jeton(void);
extern char *find_local_ip_in_network_cidr(const char *);

static int fails = 0;

static void check(int cond, const char *label) {
    if (cond) printf("  PASS %s\n", label);
    else { fails++; printf("  FAIL %s\n", label); }
}

static void *promote_local(void *arg) {
    (void)arg;
    usleep(300000); /* 300 ms : le thread principal est déjà en attente */

    cdsm_peer_t *np = calloc(1, sizeof(*np));
    if (!np) return NULL;
    snprintf(np[0].ip, sizeof(np[0].ip), "%s", "127.0.0.1");

    int needs_cnt = 0, added = 0;
    CDSM_GLOBALS_WRLOCK();
    char **needs = cdsm_peers_replace_locked(np, 1, &needs_cnt, &added);
    CDSM_GLOBALS_WRUNLOCK();
    for (int i = 0; i < needs_cnt; i++) free(needs[i]);
    free(needs);
    return NULL;
}

int main(void) {
    printf("test_token_liveness : re-election pendant l'attente (R-3)\n");

    /* Table initiale : 10.0.0.0 est l'IP minimale, 127.0.0.1 est locale. */
    cdsm_peer_t *t = calloc(2, sizeof(*t));
    if (!t) { printf("  FAIL allocation table\n"); return 1; }
    snprintf(t[0].ip, sizeof(t[0].ip), "%s", "10.0.0.0");
    snprintf(t[1].ip, sizeof(t[1].ip), "%s", "127.0.0.1");

    cidr = "127.0.0.0/24";
    port = 29860;
    CDSM_GLOBALS_WRLOCK();
    cdsm_peers = t;
    cdsm_peer_count = 2;
    has_jeton = 0;
    CDSM_GLOBALS_WRUNLOCK();

    char *local = find_local_ip_in_network_cidr(cidr);
    check(local && strcmp(local, "127.0.0.1") == 0, "IP locale resolue (127.0.0.1)");
    free(local);

    pthread_t th;
    check(pthread_create(&th, NULL, promote_local, NULL) == 0, "thread de promotion cree");

    alarm(5); /* garde-fou : sans correctif, wait_for_jeton ne rend jamais */
    wait_for_jeton();
    alarm(0);

    pthread_join(th, NULL);

    CDSM_GLOBALS_RDLOCK();
    int got = has_jeton;
    int n = cdsm_peer_count;
    CDSM_GLOBALS_RDUNLOCK();

    check(n == 1, "la table ne contient plus que l'IP locale");
    check(got == 1, "le jeton a ete re-attribue a l'IP minimale");

    cdsm_peers_free();
    printf("  ---- %d FAIL ----\n", fails);
    return fails == 0 ? 0 : 1;
}
