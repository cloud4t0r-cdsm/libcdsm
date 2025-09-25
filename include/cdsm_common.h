// Accès à l'epoch courante de la SHM
#include <stdint.h>
uint64_t cdsm_get_epoch();
/* cdsm_common */
#include <semaphore.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pthread.h> /* nécessaire pour pthread_rwlock_t */

// Structure pour stocker les informations de la mémoire partagée
#include "cdsm_shm.h"
extern cdsm_shm_info_t* cdsm_current_instance;

/* modes d ecriture dans les logs, peuvent etre conjuges */

#define LOG_INFO   0x00000001 /* log dans le fichier de sortie des logs */
#define LOG_WARN   0x00000002 /* log dans le fichier de sortie des erreurs + mail haute priorite */
#define LOG_ERR    0x00000004 /* log dans le fichier de sortie des erreurs + mail */
#define LOG_STD    0x00000008 /* log sur la sortie standard stdout         */
#define LOG_STR    0x00000010 /* log sur la sortie standard des err stderr */
/* taille des buffers */
#define BUFLEN1  1024
#define BUFLEN2  2 * BUFLEN1
#define BUFLEN3  3 * BUFLEN1
#define BUFLEN4  4 * BUFLEN1
#define BUFLEN10  10 * BUFLEN1
/**/
#define AES_KEY_SIZE 32    // Taille de la clé AES-256 (32 octets)
#define AES_BLOCK_SIZE 16  // Taille d'un bloc AES
/**/
/* Chiffrement + compression */
void cdsm_derive_key_iv(unsigned char key[AES_KEY_SIZE], unsigned char iv[AES_BLOCK_SIZE]);
unsigned char *cdsm_compress_encrypt(const void *input, size_t input_len, size_t *cipher_len,
                                     const unsigned char *key, const unsigned char *iv);
unsigned char *cdsm_decrypt_uncompress(const void *cipher, size_t cipher_len, size_t *plain_len,
                                       const unsigned char *key, const unsigned char *iv, size_t original_len);
// Structure pour stocker les informations de la mémoire partagée
#include "cdsm_shm.h"
// Structure pour stocker les informations de connexion
#ifndef CDSM_CONNINFO_T_DEFINED
#define CDSM_CONNINFO_T_DEFINED
typedef struct {
    int sockfd; // Descripteur de socket
    struct sockaddr_in server_addr; // Adresse du serveur
} connection_info_t;
#endif

#ifdef LIBCDSM
extern void* update_dsm(void* );
extern void* update_shm(void* );
extern void* update_ips(void* );
extern void* token_listener_thread(void* );
int has_jeton;
const char * token;
const char * cidr;
int port;
int count;
char** open_ips;
/* Protection RW pour open_ips + count (accès concurrents multi-threads) */
pthread_rwlock_t ips_rwlock; /* writer: update_ips, readers: broadcast/jeton/initialisation */
extern volatile int cdsm_global_stop; /* drapeau d'arrêt global pour threads blocants */

/* Macros d'aide pour accès protégés à la liste des IPs */
#define IPS_RDLOCK()   pthread_rwlock_rdlock(&ips_rwlock)
#define IPS_RDUNLOCK() pthread_rwlock_unlock(&ips_rwlock)
#define IPS_WRLOCK()   pthread_rwlock_wrlock(&ips_rwlock)
#define IPS_WRUNLOCK() pthread_rwlock_unlock(&ips_rwlock)
#else
extern int has_jeton;
extern const char * token;
extern const char * cidr;
extern int port;
extern int count;
extern char** open_ips;
extern volatile int cdsm_global_stop;
extern pthread_rwlock_t ips_rwlock; /* rwlock partagé (lecteurs multiples) */
#endif

/* Prototypes pour gestion file d'attente initialisation nouveaux noeuds */
void cdsm_enqueue_pending_init(const char *ip);
void cdsm_flush_pending_init();
