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
#include <semaphore.h>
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
 * applicatif par ces helpers. NB : ce sémaphore est local à la machine, il
 * ne fournit PAS d'exclusion mutuelle distribuée. */
static inline void cdsm_test_lock(cdsm_shm_info_t *h)   { if (h && h->shm_sem) sem_wait(h->shm_sem); }
static inline void cdsm_test_unlock(cdsm_shm_info_t *h) { if (h && h->shm_sem) sem_post(h->shm_sem); }

#endif /* CDSM_TEST_SHARED_H */
