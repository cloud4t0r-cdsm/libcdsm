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

/* Structure SHM */
#include "cdsm_shm.h"
#include "cdsm_crypto.h"

/* ================================================================
 * Verrou RW global pour les variables partagées entre threads :
 *   open_ips, count, has_jeton
 * Règle : toute lecture → rdlock, toute écriture → wrlock.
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
                                     const unsigned char *key, const unsigned char *iv);
unsigned char *cdsm_decrypt_uncompress(const void *cipher, size_t cipher_len, size_t *plain_len,
                                       const unsigned char *key, const unsigned char *iv, size_t original_len);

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
extern int count;
extern char **open_ips;

/* Suivi des échecs d'envoi de jeton par IP */
extern int *cdsm_token_fail_counts;
extern time_t cdsm_last_token_sent;
extern time_t cdsm_last_token_recv;
extern int cdsm_relection_in_progress;

/* Drapeau d'arrêt global pour threads blocants */
extern volatile int cdsm_global_stop;

/* Prototypes threads internes (utilisés uniquement par libcdsm.c) */
extern void* update_dsm(void*);
extern void* update_shm(void*);
extern void* update_ips(void*);
extern void* token_listener_thread(void*);

/* Réaligne / libère la table ip_infos (définie dans refresh_dsm.c).
   cdsm_reset_ip_infos à appeler sous CDSM_GLOBALS_WRLOCK. */
void cdsm_reset_ip_infos(unsigned int n);
void cdsm_free_ip_infos(void);

/* Prototypes pour gestion file d'attente initialisation nouveaux noeuds */
void cdsm_enqueue_pending_init(const char *ip);
void cdsm_flush_pending_init(void);

#endif /* CDSM_COMMON_H */
