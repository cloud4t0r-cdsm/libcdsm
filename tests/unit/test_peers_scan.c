/* test_peers_scan.c — R-6 : un scan vide ne purge pas la table des pairs.
 *
 * `generate_peers()` rend un tableau non-NULL avec count=0 quand toutes les
 * sondes échouent (hoquet réseau, interface en cours de configuration). Purger
 * sur cette base ferait passer le nœud en mode solo et écraserait l'état du
 * cluster au retour. cdsm_peers_prune_after_scan() ignore ce cas ; un scan
 * non vide conserve la purge normale des pairs absents.
 *
 * Pas de cdsm_init : on construit la table à la main, comme
 * test_peers_race.c. Le rwlock global est initialisé statiquement.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cdsm_common.h"

static int fails = 0;

static void check(int cond, const char *label) {
    if (cond) printf("  PASS %s\n", label);
    else { fails++; printf("  FAIL %s\n", label); }
}

static int table_has(const char *ip) {
    CDSM_GLOBALS_RDLOCK();
    int found = cdsm_peer_find_locked(ip) >= 0;
    CDSM_GLOBALS_RDUNLOCK();
    return found;
}

static int table_count(void) {
    CDSM_GLOBALS_RDLOCK();
    int n = cdsm_peer_count;
    CDSM_GLOBALS_RDUNLOCK();
    return n;
}

int main(void) {
    printf("test_peers_scan : purge apres scan (R-6)\n");

    cdsm_peer_t *t = calloc(2, sizeof(*t));
    if (!t) { printf("  FAIL allocation table\n"); return 1; }
    snprintf(t[0].ip, sizeof(t[0].ip), "%s", "10.0.0.1");
    snprintf(t[1].ip, sizeof(t[1].ip), "%s", "10.0.0.2");

    CDSM_GLOBALS_WRLOCK();
    cdsm_peers = t;
    cdsm_peer_count = 2;
    CDSM_GLOBALS_WRUNLOCK();

    /* Scan vide (count=0) : aucune purge. */
    cdsm_peers_prune_after_scan(NULL, 0);
    check(table_count() == 2 && table_has("10.0.0.1") && table_has("10.0.0.2"),
          "scan vide : les deux pairs sont conserves");

    /* Scan non vide : le pair absent est purge, le present reste. */
    cdsm_peer_t seen[1];
    memset(seen, 0, sizeof(seen));
    snprintf(seen[0].ip, sizeof(seen[0].ip), "%s", "10.0.0.1");
    cdsm_peers_prune_after_scan(seen, 1);
    check(table_count() == 1 && table_has("10.0.0.1") && !table_has("10.0.0.2"),
          "scan non vide : pair absent purge, pair vu conserve");

    /* R-14 : cdsm_peer_min_ip() rend une copie thread-local, pas un pointeur
       dans la table. On lit le pointeur APRÈS la libération de la table :
       l'ancienne implémentation rendait un pointeur pendulaire (UAF, fatal
       sous ASan). */
    const char *minp = cdsm_peer_min_ip();
    cdsm_peers_free();
    char min_copy[16];
    snprintf(min_copy, sizeof(min_copy), "%s", minp ? minp : "");
    check(strcmp(min_copy, "10.0.0.1") == 0,
          "peer_min_ip rend une copie valable apres liberation de la table");

    printf("  ---- %d FAIL ----\n", fails);
    return fails == 0 ? 0 : 1;
}
