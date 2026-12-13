/* test_sessions — proto v6 : table des clés de session par pair.
 *
 * Oracles :
 *  - courante valide (TTL), précédente conservée pendant la grâce ;
 *  - la précédente expire avant la courante ;
 *  - un changement d'iid (pair redémarré) purge les deux clés ;
 *  - les IP sont indépendantes ; une clé inconnue n'apparaît jamais ;
 *  - invalidation et effacement global.
 *
 * TTL et grâce sont raccourcis par l'environnement (2 s / 0,5 s) pour garder
 * le test court. Les marges de sommeil sont larges : sous ASan le test doit
 * rester stable.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "cdsm_sessions.h"
#include "cdsm_peers.h"

static int fails = 0;
static void check(int cond, const char *label) {
    if (!cond) { printf("FAIL %s\n", label); fails++; }
}

static int has_key(unsigned char keys[2][32], int n, const unsigned char *want) {
    for (int i = 0; i < n; i++)
        if (memcmp(keys[i], want, 32) == 0) return 1;
    return 0;
}

int main(void) {
    setenv("CDSM_SESSION_TTL_MS", "2000", 1);
    setenv("CDSM_SESSION_GRACE_MS", "500", 1);

    unsigned char iid1[16], iid2[16], k1[32], k2[32], k3[32], out[32];
    memset(iid1, 0x11, sizeof(iid1));
    memset(iid2, 0x22, sizeof(iid2));
    for (int i = 0; i < 32; i++) { k1[i] = (unsigned char)i; k2[i] = (unsigned char)(i ^ 0xAA); k3[i] = (unsigned char)(i ^ 0x55); }

    cdsm_sessions_free();

    /* Rien pour une IP inconnue. */
    check(cdsm_sessions_current("10.0.0.9", out) != 0, "IP inconnue sans cle");

    /* Première clé. */
    cdsm_sessions_store("10.0.0.2", iid1, k1);
    check(cdsm_sessions_current("10.0.0.2", out) == 0 && memcmp(out, k1, 32) == 0,
          "courante = k1");

    /* Remplacement : k2 courante, k1 précédente. */
    cdsm_sessions_store("10.0.0.2", iid1, k2);
    unsigned char keys[2][32];
    int n = cdsm_sessions_candidates("10.0.0.2", keys);
    check(n == 2 && has_key(keys, n, k1) && has_key(keys, n, k2), "k1 et k2 acceptees apres remplacement");
    check(cdsm_sessions_current("10.0.0.2", out) == 0 && memcmp(out, k2, 32) == 0,
          "courante = k2");

    /* Après la grâce, la précédente disparaît, la courante reste. */
    usleep(700000);
    n = cdsm_sessions_candidates("10.0.0.2", keys);
    check(n == 1 && has_key(keys, n, k2), "precedente expiree apres la grace");

    /* Après le TTL, plus rien. */
    usleep(1600000);
    check(cdsm_sessions_candidates("10.0.0.2", keys) == 0, "courante expiree apres le TTL");
    check(cdsm_sessions_current("10.0.0.2", out) != 0, "courante expiree : lookup echoue");

    /* Une même clé réenregistrée rafraîchit sans créer de précédente. */
    cdsm_sessions_store("10.0.0.2", iid1, k3);
    cdsm_sessions_store("10.0.0.2", iid1, k3);
    n = cdsm_sessions_candidates("10.0.0.2", keys);
    check(n == 1 && memcmp(keys[0], k3, 32) == 0, "meme cle : pas de doublon");

    /* Redémarrage du pair : changement d'iid = purge. */
    cdsm_sessions_store("10.0.0.2", iid2, k1);
    n = cdsm_sessions_candidates("10.0.0.2", keys);
    check(n == 1 && memcmp(keys[0], k1, 32) == 0, "iid change : anciennes cles purgees");

    /* IP indépendantes. */
    cdsm_sessions_store("10.0.0.3", iid1, k2);
    check(cdsm_sessions_current("10.0.0.3", out) == 0 && memcmp(out, k2, 32) == 0,
          "IP distincte : cle propre");
    check(cdsm_sessions_current("10.0.0.2", out) == 0 && memcmp(out, k1, 32) == 0,
          "IP 10.0.0.2 inchangee");

    /* Invalidation ciblée puis effacement global. */
    cdsm_sessions_invalidate("10.0.0.2");
    check(cdsm_sessions_current("10.0.0.2", out) != 0, "invalidate ciblee");
    check(cdsm_sessions_current("10.0.0.3", out) == 0, "invalidate n'affecte pas les autres");
    cdsm_sessions_free();
    check(cdsm_sessions_current("10.0.0.3", out) != 0, "free efface tout");

    if (fails) { printf("test_sessions : %d FAIL\n", fails); return 1; }
    printf("test_sessions : PASS\n");
    return 0;
}
