/* cdsm_test_shared.h — Structure applicative commune aux programmes de test
 *
 * Tous les noeuds participant au même cluster de test DOIVENT utiliser :
 *   - le même token (CDSM_TEST_TOKEN),
 *   - le même CIDR et le même port,
 *   - la même taille de SHM (sizeof(cdsm_test_shm_t)).
 */
#ifndef CDSM_TEST_SHARED_H
#define CDSM_TEST_SHARED_H

#include <stdint.h>
#include <string.h>
#include "libcdsm.h"

#define CDSM_TEST_TOKEN   "CDSMTEST123"  /* identique sur tous les noeuds */
#define CDSM_TEST_SLOTS   8              /* nombre de writer ids possibles (0..7) */
#define CDSM_TEST_MSGLEN  96

/* Structure partagée/synchronisée sur tout le cluster */
typedef struct {
    uint64_t version;                   /* incrémenté à chaque écriture (tous writers confondus) */
    int      slot[CDSM_TEST_SLOTS];     /* compteur d'écritures par writer id */
    int      last_writer;               /* id du dernier writer ayant écrit */
    char     message[CDSM_TEST_MSGLEN]; /* dernier message texte */
} cdsm_test_shm_t;

/* Verrou LOCAL autour de la SHM : les threads internes de la lib y accèdent
 * aussi (réception de snapshots, calcul CRC). On encadre donc tout accès
 * applicatif par ces helpers. NB : ce verrou est local à la machine, il
 * ne fournit PAS d'exclusion mutuelle distribuée.
 *
 * D-5 : depuis la v2 de l'API, le verrou est un robust mutex logé DANS le
 * segment. Il survit donc au crash d'un processus : le suivant qui le prend
 * récupère la main (EOWNERDEAD) au lieu de se bloquer à jamais. C'est ce que
 * fait cdsm_shm_lock() ; un sem_wait() sur l'ancien shm_sem ne le fait pas. */
static inline void cdsm_test_lock(cdsm_shm_info_t *h)   { (void)cdsm_shm_lock(h); }
static inline void cdsm_test_unlock(cdsm_shm_info_t *h) { (void)cdsm_shm_unlock(h); }

#endif /* CDSM_TEST_SHARED_H */
