/* test_peers_race — course table des pairs / re-election du jeton.
 *
 * Motif recherche (corrige en v2.1) : cdsm_maybe_trigger_reelection() lisait
 * `min_ip = cdsm_peers[0].ip` sous rdlock, puis le relisait APRES le unlock
 * pour le copier. Entre les deux, le thread de scan (update_ips) peut
 * remplacer la table : cdsm_peers_replace_locked() fait free(cdsm_peers),
 * et min_ip devient un pointeur pendule -> lecture de memoire liberee.
 *
 * Le test monte la pression :
 *   thread A : declenche la re-election en boucle (jeton perdu, rotation
 *              perimee, IP locale == IP minimale => branche should_elect)
 *   thread B : remplace la table des pairs en boucle (free de l'ancienne)
 *
 * Sans ASan, la lecture pendule est generalement silencieuse : le test
 * passe. Avec ASan (-fsanitize=address), elle est fatale : le test echoue
 * avec "heap-use-after-free" (free dans peers.c, lecture dans jetons.c).
 * C'est l'oracle de non-regression ; il doit etre lance sous ASan, par
 * exemple (toutes les sources de src/ sauf les binaires d'exemple) :
 *   gcc -g -O1 -fsanitize=address,undefined -DHAVE_CONFIG_H \
 *       -I<build> -Iinclude -Isrc -o test_peers_race \
 *       tests/unit/test_peers_race.c <sources src/> -lssl -lcrypto -lz -lpthread
 * puis ./test_peers_race
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#include <stdatomic.h>
#include "cdsm_common.h"
#include "cdsm_peers.h"

extern void cdsm_maybe_trigger_reelection(void);

/* atomic_int : `volatile` ne garantissait pas la visibilité de l'arrêt
   entre le thread principal et les deux threads de stress (TSan). */
static atomic_int stop = 0;

/* Thread A : force la branche de re-election a chaque iteration. */
static void *reelection_loop(void *arg) {
    (void)arg;
    while (!stop) {
        CDSM_GLOBALS_WRLOCK();
        has_jeton = 0;                       /* on ne detient pas le jeton */
        CDSM_GLOBALS_WRUNLOCK();
        cdsm_last_token_recv = time(NULL) - 60;  /* rotation perimee (>10s) */
        cdsm_maybe_trigger_reelection();
    }
    return NULL;
}

/* Thread B : remplace la table en continu — chaque remplacement libere
   l'ancienne table, donc tout pointeur rendu avant (min_ip) devient pendule. */
static void *churn_loop(void *arg) {
    (void)arg;
    while (!stop) {
        cdsm_peer_t *np = calloc(1, sizeof(cdsm_peer_t));
        if (!np) return NULL;
        snprintf(np->ip, sizeof(np->ip), "127.0.0.1");
        CDSM_GLOBALS_WRLOCK();
        int needs_cnt = 0, added = 0;
        char **needs = cdsm_peers_replace_locked(np, 1, &needs_cnt, &added);
        CDSM_GLOBALS_WRUNLOCK();
        for (int i = 0; i < needs_cnt; i++) free(needs[i]);
        free(needs);
    }
    return NULL;
}

int main(void) {
    /* CIDR loopback : find_local_ip_in_network_cidr renvoie 127.0.0.1,
       egal a l'entree unique de la table => should_elect = 1 a chaque passe. */
    cidr  = "127.0.0.0/8";
    token = "RACE-TEST";

    pthread_t ta, tb;
    if (pthread_create(&ta, NULL, reelection_loop, NULL) != 0 ||
        pthread_create(&tb, NULL, churn_loop, NULL) != 0) {
        printf("test_peers_race: pthread_create echoue\n");
        return 1;
    }

    /* 3 s de pression : sous ASan, la collision free/lecture se produit en
       quelques centaines de millisecondes. */
    for (int i = 0; i < 30 && !stop; i++) usleep(100000);
    stop = 1;
    pthread_join(ta, NULL);
    pthread_join(tb, NULL);

    cdsm_peers_free();
    printf("test_peers_race : 3 s de course table/re-election — pas d'erreur memoire\n");
    return 0;
}
