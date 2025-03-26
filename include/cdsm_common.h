/* cdsm_common */
#include <semaphore.h>
#include <netinet/in.h>
#include <arpa/inet.h>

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
// Structure pour stocker les informations de la mémoire partagée
typedef struct {
    void* shm_ptr;         // Pointeur vers la mémoire partagée
    size_t shm_size;       // Taille de la mémoire partagée
    sem_t* shm_sem;        // Sémaphore pour synchroniser les accès
    pthread_t shm_thread;  // Thread pour les mises à jour dsm
    pthread_t shm_thread2;  // Thread pour les mises à jour shm
    pthread_t shm_thread3;  // Thread pour les mises à jour des ips des noeuds du cluster
    int stop_thread;       // Flag pour arrêter le thread
} cdsm_shm_info_t;

// Structure pour stocker les informations de connexion
typedef struct {
    int sockfd; // Descripteur de socket
    struct sockaddr_in server_addr; // Adresse du serveur
} connection_info_t;

#ifdef LIBCDSM
extern void* update_dsm(void* );
extern void* update_shm(void* );
extern void* update_ips(void* );
int has_jeton;
const char * token;
const char * cidr;
int port;
int count;
char** open_ips;
#else
extern int has_jeton;
extern const char * token;
extern const char * cidr;
extern int port;
extern int count;
extern char** open_ips;
#endif
