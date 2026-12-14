/* cdsm_common.h — Définitions communes libcdsm */
#ifndef CDSM_COMMON_H
#define CDSM_COMMON_H

#include <stdint.h>
#include <stddef.h>
#include <semaphore.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <time.h>
#include <stdatomic.h>

/* Structure SHM */
#include "cdsm_shm.h"
#include "cdsm_crypto.h"
#include "cdsm_peers.h"

/* ================================================================
 * Verrou RW global pour les variables partagées entre threads :
 *   cdsm_peers / cdsm_peer_count (voir peers.c), has_jeton
 * Règle : toute lecture → rdlock, toute écriture → wrlock.
 * Préférer les accesseurs de cdsm_peers.h : ils prennent le verrou.
 * ================================================================ */
extern pthread_rwlock_t cdsm_globals_rwlock;

/* Macros d'accès pour simplifier l'usage dans le code existant */
#define CDSM_GLOBALS_RDLOCK()  pthread_rwlock_rdlock(&cdsm_globals_rwlock)
#define CDSM_GLOBALS_RDUNLOCK() pthread_rwlock_unlock(&cdsm_globals_rwlock)
#define CDSM_GLOBALS_WRLOCK()  pthread_rwlock_wrlock(&cdsm_globals_rwlock)
#define CDSM_GLOBALS_WRUNLOCK() pthread_rwlock_unlock(&cdsm_globals_rwlock)

/* Instance globale active */
extern cdsm_shm_info_t* cdsm_current_instance;

/* Accès à l'epoch courante de la SHM (thread-safe via shm_info->lock) */
uint64_t cdsm_get_epoch(void);

/* modes d ecriture dans les logs, peuvent etre conjuges */
#define LOG_INFO   0x00000001
#define LOG_WARN   0x00000002
#define LOG_ERR    0x00000004
#define LOG_STD    0x00000008
#define LOG_STR    0x00000010

/* taille des buffers */
#define BUFLEN1  1024
#define BUFLEN2  (2 * BUFLEN1)
#define BUFLEN3  (3 * BUFLEN1)
#define BUFLEN4  (4 * BUFLEN1)
#define BUFLEN10 (10 * BUFLEN1)

/* Longueur maximale autorisée pour le token (hors '\0').
   Bornée pour éviter toute troncature des noms dérivés (SHM, sémaphore,
   fichiers de log, verrou) construits à partir du token. */
#define CDSM_TOKEN_MAXLEN 200

unsigned char *cdsm_compress_encrypt(const void *input, size_t input_len, size_t *cipher_len,
                                     const unsigned char *key, const unsigned char *iv,
                                     const unsigned char *aad, size_t aad_len);
/* Proto v6 : compression et chiffrement séparés, pour chiffrer une seule
   fois-compressé avec une clé de session par destinataire. */
unsigned char *cdsm_compress(const void *input, size_t input_len, size_t *output_len);
unsigned char *cdsm_encrypt(const void *plain, size_t plain_len, size_t *cipher_len,
                            const unsigned char *key, const unsigned char *iv,
                            const unsigned char *aad, size_t aad_len);
unsigned char *cdsm_decrypt_uncompress(const void *cipher, size_t cipher_len, size_t *plain_len,
                                       const unsigned char *key, const unsigned char *iv,
                                       size_t original_len,
                                       const unsigned char *aad, size_t aad_len);

/* Structure pour stocker les informations de connexion */
#ifndef CDSM_CONNINFO_T_DEFINED
#define CDSM_CONNINFO_T_DEFINED
typedef struct {
    int sockfd;
    struct sockaddr_in server_addr;
} connection_info_t;
#endif

/* ================================================================
 * Variables globales partagées — TOUTES protégées par cdsm_globals_rwlock
 * Déclarées extern ici, définies UNE SEULE FOIS dans libcdsm.c
 * ================================================================ */
extern int has_jeton;
extern const char *token;
extern const char *cidr;
extern int port;

/* D-13 : secret de cluster etire (Argon2id du token depuis v7, PBKDF2 en
   v4-v6 ; sel = CIDR normalise + port). Calcule UNE fois au cdsm_init, avant
   threads et logs. Materiau
   unique de tout ce qui prouve ou derive le token (handshake, cle/IV,
   HMAC jeton, noms de logs). Immuable apres init — pas protege par le
   rwlock. */
extern unsigned char cdsm_secret[CDSM_SECRET_SIZE];

/* Proto v6 (D-13) : sous-clés dérivées une fois au cdsm_init. Le secret
   étiré n'est plus utilisé directement par les usages (handshake, jeton,
   noms) : chaque usage a sa clé, et sa séparation de domaine. Immuables
   après init ; effacées au cleanup. */
extern cdsm_keys_t cdsm_keys;

/* Identité d'instance de CE processus (16 octets aléatoires, générés au
   cdsm_init). Échangée lors du handshake : c'est ce qui permet à un pair de
   détecter un redémarrage, même si son IP n'a jamais quitté la table. */
extern unsigned char cdsm_local_iid[CDSM_IID_SIZE];

/* Suivi des échecs d'envoi de jeton : porté par cdsm_peer_t.token_fail_count
   (voir cdsm_peers.h) et journalisé par release_jeton(). Plus de tableau
   parallèle cdsm_token_fail_counts (R-9). */
extern time_t cdsm_last_token_sent;
extern time_t cdsm_last_token_recv;
extern int cdsm_relection_in_progress;

/* Drapeau d'arrêt global pour threads blocants.
   `atomic_int` : il est lu dans les boucles des 5 threads internes sans
   verrou et écrit par cdsm_cleanup(). `volatile` seul ne garantissait ni
   l'atomicité ni l'absence de course (détectée par TSan sur
   jetons.c/scanlan.c). Même taille qu'un int : disposition ABI inchangée. */
extern atomic_int cdsm_global_stop;

/* R-29 : coupe-circuit de journalisation pour les harnais (fuzzing,
   benchmarks). Vaut 0 en usage normal ; mis à 1, Log() rend immédiatement. */
extern int cdsm_log_silent;

/* Harnais loopback (tests/netns sans user namespace) : lie un socket sortant
   a CDSM_LAB_LOCAL_IP (port ephemere) pour que chaque noeud ait une IP source
   distincte sur 127/8. Sans effet si la variable est absente ou invalide.
   Jamais utilisee en production. */
void cdsm_lab_bind_source(int fd);

/* Prototypes threads internes (utilisés uniquement par libcdsm.c) */
extern void* update_dsm(void*);
extern void* update_shm(void*);
extern void* update_ips(void*);
extern void* token_listener_thread(void*);

/* Les compteurs d'échec (diffusion et passage du jeton) sont désormais portés
   par cdsm_peer_t : un seul tableau structuré au lieu de trois tableaux
   parallèles qui se désynchronisaient. Voir cdsm_peers.h. */

/* Prototypes pour gestion file d'attente initialisation nouveaux noeuds */
void cdsm_enqueue_pending_init(const char *ip);
void cdsm_flush_pending_init(void);

#endif /* CDSM_COMMON_H */
