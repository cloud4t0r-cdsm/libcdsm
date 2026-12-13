/* cdsm_sessions.h — clés de session éphémères par pair (proto v6).
 *
 * Une session est une clé symétrique de 32 octets établie par le handshake
 * ECDHE-PSK (X25519 éphémère + tags HMAC sous cdsm_keys.hs). Elle est
 * identifiée par l'IP du pair et rattachée à son identité d'instance (iid).
 *
 * Deux emplacements par pair :
 *   - courante : utilisée pour émettre, valide CDSM_SESSION_TTL_MS ;
 *   - précédente : conservée CDSM_SESSION_GRACE_MS après remplacement, pour
 *     absorber les handshakes simultanés dans les deux sens (deux clés
 *     légitimes coexistent le temps d'un scan).
 *
 * Accès protégés par un rwlock interne ; les clés sont toujours copiées chez
 * l'appelant, aucun pointeur vers la table n'est rendu.
 */
#ifndef CDSM_SESSIONS_H
#define CDSM_SESSIONS_H

#include <stdint.h>
#include "cdsm_peers.h"

#define CDSM_SESSION_SLOTS     256
#define CDSM_SESSION_TTL_MS    30000  /* 3 intervalles de scan            */
#define CDSM_SESSION_GRACE_MS  10000  /* validité de l'ancienne clé       */

/* Enregistre/rafraîchit la session (ip, iid, key). Une clé différente de la
   courante devient la précédente. Un changement d'iid purge l'ancienne clé. */
void cdsm_sessions_store(const char *ip, const unsigned char iid[CDSM_IID_SIZE],
                         const unsigned char key[32]);

/* Copie la clé courante valide. Retourne 0 si trouvée, -1 sinon. */
int cdsm_sessions_current(const char *ip, unsigned char key[32]);

/* Copie jusqu'à 2 clés valides (courante puis précédente), dédupliquées.
   Retourne le nombre (0, 1 ou 2). `keys` doit avoir la place pour 2 clés. */
int cdsm_sessions_candidates(const char *ip, unsigned char keys[2][32]);

/* Invalide (et efface) toutes les clés du pair — redémarrage détecté. */
void cdsm_sessions_invalidate(const char *ip);

/* Efface toute la table (cdsm_cleanup). */
void cdsm_sessions_free(void);

#endif /* CDSM_SESSIONS_H */
