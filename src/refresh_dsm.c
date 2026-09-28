#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <semaphore.h>
#include <pthread.h>
#include <errno.h>
#include <zlib.h> // Pour le calcul du CRC32
#include "cdsm_common.h"
#include "cdsm_proto.h"

extern void Log(unsigned short int mode,char *message);
extern int establish_connection(connection_info_t* , const char* , int );
extern void wait_for_jeton();
extern void release_jeton();
extern char *find_local_ip_in_network_cidr(const char *);
static void broadcast_shm_to_cluster(void* data, size_t size);
/* ---------------------------------------------------------------------
 * Helper structures and globals for IP failure tracking
 * --------------------------------------------------------------------- */
typedef struct {
    int fail_count;
} ip_info_t;

/* Array of ip_info_t parallel to open_ips — capacity tracked separately
   (ip_infos is grow-only; realigned wholesale by cdsm_reset_ip_infos()). */
static ip_info_t *ip_infos = NULL;
static size_t ip_infos_cap = 0;

#define CDSM_IP_PURGE_THRESHOLD 3

/* Find index of an IP in a local array, returns -1 if not found */
static int find_ip_index(const char *ip, int count, char **ips) {
    for (int i = 0; i < count; ++i) {
        if (ips[i] && strcmp(ips[i], ip) == 0)
            return i;
    }
    return -1;
}

/* Remove an IP from open_ips and ip_infos arrays.
   MUST be called with CDSM_GLOBALS_WRLOCK() held. */
static void purge_ip(const char *ip) {
    int idx = find_ip_index(ip, count, open_ips);
    if (idx < 0)
        return;
    /* Free the string */
    free(open_ips[idx]);
    /* Shift remaining entries */
    for (int i = idx; i < count - 1; ++i) {
        open_ips[i] = open_ips[i + 1];
        ip_infos[i] = ip_infos[i + 1];
    }
    open_ips[count - 1] = NULL;
    ip_infos[count - 1] = (ip_info_t){0};
    count--;
}

/* Realigned ip_infos wholesale (new array, all zeroed).
   MUST be called with CDSM_GLOBALS_WRLOCK() held. */
void cdsm_reset_ip_infos(unsigned int n) {
    free(ip_infos);
    ip_infos = calloc(n ? n : 1, sizeof(ip_info_t));
    ip_infos_cap = ip_infos ? n : 0;
}

/* Free ip_infos entirely (called from cdsm_cleanup).
   MUST be called with CDSM_GLOBALS_WRLOCK() held. */
void cdsm_free_ip_infos(void) {
    free(ip_infos);
    ip_infos = NULL;
    ip_infos_cap = 0;
}

/* Ensure ip_infos capacity >= n. Grow-only; new slots zeroed.
   MUST be called with CDSM_GLOBALS_WRLOCK() held. */
static void ip_infos_ensure_cap(unsigned int n) {
    if (ip_infos_cap >= n) return;
    size_t new_count = n ? n : 1;
    ip_info_t *grown = realloc(ip_infos, new_count * sizeof(ip_info_t));
    if (!grown) return;
    memset(grown + ip_infos_cap, 0, (new_count - ip_infos_cap) * sizeof(ip_info_t));
    ip_infos = grown;
    ip_infos_cap = new_count;
}

/* Increment fail_count for ip and purge it once it reaches the threshold.
   Locks the globals briefly per event. Returns 1 if purged. */
static int record_ip_failure(const char *ip) {
    int purged = 0;
    CDSM_GLOBALS_WRLOCK();
    int idx = find_ip_index(ip, count, open_ips);
    if (idx >= 0) {
        ip_infos[idx].fail_count++;
        if (ip_infos[idx].fail_count >= CDSM_IP_PURGE_THRESHOLD) {
            purge_ip(ip);
            purged = 1;
        }
    }
    CDSM_GLOBALS_WRUNLOCK();
    return purged;
}

/* Reset fail_count for ip on successful contact. */
static void record_ip_success(const char *ip) {
    CDSM_GLOBALS_WRLOCK();
    int idx = find_ip_index(ip, count, open_ips);
    if (idx >= 0)
        ip_infos[idx].fail_count = 0;
    CDSM_GLOBALS_WRUNLOCK();
}

void cdsm_flush_pending_init();
unsigned long calculate_crc32(const void *, size_t );
void* update_dsm(void* );

extern cdsm_shm_info_t* cdsm_current_instance;
//
// Globales
static __thread char buff[4096]; /* buffer de Logging thread-local */
extern volatile int cdsm_global_stop;

// Nouvelle fonction : diffusion à tous les noeuds connus sauf soi
static void broadcast_shm_to_cluster(void* data, size_t size) {
    /*
     * 1️⃣ Purge des IP injoignables
     * -----------------------------
     * La fonction `broadcast_shm_to_cluster` est appelée régulièrement.
     * Si la connexion à un nœud échoue, nous incrémentons un compteur de
     * `fail_count`. Lorsque celui‑ci dépasse un seuil (par défaut 3), l’IP
     * est retirée de `open_ips` et de la liste interne afin qu’elle ne
     * soit plus ré‑contactée.
     * Le code ci‑dessous conserve les variables globales dans un `rdlock`
     * afin d’éviter la contention. Le compteur est stocké dans la structure
     * `ip_info_t` (définie ci‑dessous) associée à chaque IP.
     */
    CDSM_GLOBALS_WRLOCK();
    if (!open_ips || count == 0) {
        CDSM_GLOBALS_WRUNLOCK();
        snprintf(buff,sizeof(buff),"[refres_dsm.c][broadcast] Aucun noeud découvert -> diffusion ignorée.");
        Log(LOG_INFO,buff);
        return;
    }
    /* Copier la liste d'IPs sous wrlock pour ne pas la garder trop longtemps.
       ip_infos est agrandie à la demande (grow-only) ; seuls les nouveaux
       slots sont remis à zéro — plus de reset global des fail_counts (H-2). */
    unsigned int local_count = count;
    ip_infos_ensure_cap(local_count);
    char **local_ips = malloc(local_count * sizeof(char*));
    if (!local_ips) {
        CDSM_GLOBALS_WRUNLOCK();
        snprintf(buff,sizeof(buff),"[refres_dsm.c][broadcast] Allocation copie IPs impossible.");
        Log(LOG_ERR,buff);
        return;
    }
    for (int i=0; i<local_count; i++) local_ips[i] = strdup(open_ips[i]);
    CDSM_GLOBALS_WRUNLOCK();
    for (int i=0; i<local_count; i++) {
        if (!local_ips[i]) {
            for (int j=0; j<i; j++) free(local_ips[j]);
            free(local_ips);
            snprintf(buff,sizeof(buff),"[refres_dsm.c][broadcast] strdup IP impossible.");
            Log(LOG_ERR,buff);
            return;
        }
    }

    unsigned char *cipher = NULL;
    unsigned char *obuf = NULL;
    char *local = find_local_ip_in_network_cidr(cidr);
    cdsm_shm_info_t *inst = cdsm_current_instance; // utiliser epoch
    unsigned long long epoch = inst ? inst->shm_epoch : 0ULL;
    /* Dérivation clé+IV (nonce aléatoire transmis inline dans le header) */
    unsigned char key[32], iv[CDSM_AES_GCM_IV_SIZE], nonce[CDSM_NONCE_WIRE_SIZE];
    if (cdsm_generate_nonce(nonce) != 0 || cdsm_derive_key(nonce, CDSM_NONCE_WIRE_SIZE, key) != 0 ||
        cdsm_derive_iv(nonce, CDSM_NONCE_WIRE_SIZE, iv) != 0) { if (local) free(local); goto cleanup_ips; }
    size_t cipher_len = 0;
    cipher = cdsm_compress_encrypt(data, size, &cipher_len, key, iv);
    if (!cipher) { if (local) free(local); goto cleanup_ips; }
    /* Nouveau header: [epoch(8)][orig_size(4)][cipher_size(4)][nonce(16)] */
    size_t header = sizeof(unsigned long long) + sizeof(uint32_t) + sizeof(uint32_t) + CDSM_NONCE_WIRE_SIZE;
    size_t total = header + cipher_len;
    obuf = malloc(total);
    if (!obuf) { if (local) free(local); free(cipher); goto cleanup_ips; }
    unsigned char *w = obuf;
    memcpy(w, &epoch, sizeof(unsigned long long)); w += sizeof(unsigned long long);
    uint32_t orig_size32 = (uint32_t)size;
    uint32_t cipher_size32 = (uint32_t)cipher_len;
    memcpy(w, &orig_size32, sizeof(uint32_t)); w += sizeof(uint32_t);
    memcpy(w, &cipher_size32, sizeof(uint32_t)); w += sizeof(uint32_t);
    memcpy(w, nonce, CDSM_NONCE_WIRE_SIZE); w += CDSM_NONCE_WIRE_SIZE;
    memcpy(w, cipher, cipher_len);
    for (int i=0; i<local_count; ++i) {
        const char *ip = local_ips[i];
        if (local && strcmp(local, ip)==0) continue; // ne pas s'auto-envoyer
        connection_info_t conn_info;
        if (establish_connection(&conn_info, ip, port) != 0) {
            /* Échec de connexion → incrément fail_count ; purge si seuil atteint */
            if (record_ip_failure(ip)) {
                snprintf(buff,sizeof(buff),"[refres_dsm.c][broadcast] IP purgée après échecs répétés: %s", ip);
                Log(LOG_WARN, buff);
            }
            snprintf(buff,sizeof(buff), "[refres_dsm.c][broadcast] Connexion échouée vers %s\n", ip);
            Log(LOG_ERR,buff);
            continue;
        }
        if (cdsm_send_block(conn_info.sockfd, obuf, total) != 0) {
            snprintf(buff,sizeof(buff),"[refres_dsm.c][broadcast] envoi SHM erreur [%s]", strerror(errno));
            Log(LOG_ERR,buff);
            close(conn_info.sockfd);
            continue;
        }
        /* Réussite → réinitialiser fail_count */
        record_ip_success(ip);
        close(conn_info.sockfd);
    }
    if (local) free(local);
    free(obuf);
    free(cipher);
cleanup_ips:
    for (int i=0; i<local_count; i++) free(local_ips[i]);
    free(local_ips);
    /*sprintf(buff,"[refres_dsm.c][broadcast] Terminé: %d/%d succès.\n", success, attempts);
    Log(LOG_INFO,buff); */
}

// Fonction pour calculer le checksum CRC32
unsigned long calculate_crc32(const void *data, size_t length) {
    return crc32(0, (const unsigned char *)data, length);
}

void* update_dsm(void* arg) {
    cdsm_shm_info_t* shm_info = (cdsm_shm_info_t*) arg;

    unsigned long previous_crc = 0;
    while (!shm_info->stop_thread) {
        extern void cdsm_maybe_trigger_reelection();
        cdsm_maybe_trigger_reelection();
        sem_wait(shm_info->shm_sem);
        unsigned long current_crc = calculate_crc32(shm_info->shm_ptr, shm_info->shm_size);
        if (!previous_crc) previous_crc = current_crc;
        sem_post(shm_info->shm_sem);

        int changed = (current_crc != previous_crc);
        /*if (changed) {
            printf("Changement détecté dans la mémoire partagée !\n");
            if (shm_info->shm_size > 0) {
                printf("Nouveau contenu : ");
                unsigned char *p = (unsigned char*)shm_info->shm_ptr;
                size_t dump_len = shm_info->shm_size < 64 ? shm_info->shm_size : 64;
                for (size_t i = 0; i < dump_len; ++i) printf("%02x ", p[i]);
                if (dump_len < shm_info->shm_size) printf("...");
                printf("\n");
            }
        }*/

        if (!cdsm_global_stop) {
            CDSM_GLOBALS_RDLOCK();
            int cur_count = count;
            CDSM_GLOBALS_RDUNLOCK();

            if (cur_count > 1) {
                wait_for_jeton(); // circulation régulière
                if (!cdsm_global_stop) {
                    // Si première mutation utile, enqueuer tous les pairs non encore initialisés
                    if (changed && !shm_info->initial_populate_done) {
                        int shm_non_vide = 0;
                        unsigned char *p = (unsigned char*)shm_info->shm_ptr;
                        for (size_t bi=0; bi < shm_info->shm_size; ++bi) { if (p[bi] != 0) { shm_non_vide = 1; break; } }

                        CDSM_GLOBALS_RDLOCK();
                        if (shm_non_vide && open_ips && count > 1) {
                            char *local = find_local_ip_in_network_cidr(cidr);
                            for (int i=0;i<count;i++) {
                                if (local && strcmp(open_ips[i], local)==0) continue;
                                cdsm_enqueue_pending_init(open_ips[i]);
                            }
                            if (local) free(local);
                            shm_info->initial_populate_done = 1;
                        }
                        CDSM_GLOBALS_RDUNLOCK();
                    }
                    // Flush des initialisations en attente avant éventuelle diffusion de changement
                    cdsm_flush_pending_init();
                    if (changed) {
                        // Incrémenter epoch avant diffusion
                        pthread_mutex_lock(&shm_info->lock);
                        shm_info->shm_epoch++;
                        shm_info->shm_initialized = 1;
                        pthread_mutex_unlock(&shm_info->lock);
                        broadcast_shm_to_cluster(shm_info->shm_ptr, shm_info->shm_size);
                        previous_crc = current_crc;
                    }
                    release_jeton();
                }
            } else if (changed) {
                /* Seul dans le cluster */
                pthread_mutex_lock(&shm_info->lock);
                shm_info->shm_epoch++;
                if (!shm_info->shm_initialized) shm_info->shm_initialized = 1;
                pthread_mutex_unlock(&shm_info->lock);
                previous_crc = current_crc;
            }
        }

        usleep(100000); // 100 ms
    }

    return NULL;
}


