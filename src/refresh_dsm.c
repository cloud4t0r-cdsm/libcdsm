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

/* Array of ip_info_t parallel to open_ips */
static ip_info_t *ip_infos = NULL;

/* Find index of an IP in a local array, returns -1 if not found */
static int find_ip_index(const char *ip, int count, char **ips) {
    for (int i = 0; i < count; ++i) {
        if (ips[i] && strcmp(ips[i], ip) == 0)
            return i;
    }
    return -1;
}

/* Remove an IP from open_ips and ip_infos arrays */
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
    CDSM_GLOBALS_RDLOCK();
    if (!open_ips || count == 0) {
        CDSM_GLOBALS_RDUNLOCK();
        snprintf(buff,sizeof(buff),"[refres_dsm.c][broadcast] Aucun noeud découvert -> diffusion ignorée.");
        Log(LOG_INFO,buff);
        return;
    }
    /* Copier la liste d'IPs sous rdlock pour ne pas la garder trop longtemps */
    int local_count = count;
    /* Allocate per‑IP info array matching open_ips */
    if (ip_infos == NULL) {
        ip_infos = calloc(local_count, sizeof(ip_info_t));
    } else {
        /* reallocate if count changed */
        ip_infos = realloc(ip_infos, local_count * sizeof(ip_info_t));
    }
    /* Initialize fail counts to zero */
    for (int i = 0; i < local_count; ++i)
        ip_infos[i].fail_count = 0;
    char **local_ips = malloc(local_count * sizeof(char*));
    for (int i=0; i<local_count; i++) local_ips[i] = strdup(open_ips[i]);
    CDSM_GLOBALS_RDUNLOCK();

    char *local = find_local_ip_in_network_cidr(cidr);
    cdsm_shm_info_t *inst = cdsm_current_instance; // utiliser epoch
    unsigned long long epoch = inst ? inst->shm_epoch : 0ULL;
    /* Dérivation clé+IV */
    unsigned char key[AES_KEY_SIZE], iv[AES_BLOCK_SIZE];
    cdsm_derive_key_iv(key, iv);
    size_t cipher_len = 0;
    unsigned char *cipher = cdsm_compress_encrypt(data, size, &cipher_len, key, iv);
    if (!cipher) { if (local) free(local); return; }
    unsigned long crc = calculate_crc32(cipher, cipher_len);
    /* Nouveau header: [epoch(8)][orig_size(4)][cipher_size(4)][crc32(4)] */
    size_t header = sizeof(unsigned long long) + sizeof(uint32_t) + sizeof(uint32_t) + sizeof(uint32_t);
    size_t total = header + cipher_len;
    unsigned char *obuf = malloc(total);
    if (!obuf) { if (local) free(local); free(cipher); return; }
    unsigned char *w = obuf;
    memcpy(w, &epoch, sizeof(unsigned long long)); w += sizeof(unsigned long long);
    uint32_t orig_size32 = (uint32_t)size;
    uint32_t cipher_size32 = (uint32_t)cipher_len;
    memcpy(w, &orig_size32, sizeof(uint32_t)); w += sizeof(uint32_t);
    memcpy(w, &cipher_size32, sizeof(uint32_t)); w += sizeof(uint32_t);
    memcpy(w, &crc, sizeof(uint32_t)); w += sizeof(uint32_t);
    memcpy(w, cipher, cipher_len);
    int purge_threshold = 3; // nombre d’échecs consécutifs avant purge
    for (int i=0; i<local_count; ++i) {
        const char *ip = local_ips[i];
        if (local && strcmp(local, ip)==0) continue; // ne pas s'auto-envoyer
        connection_info_t conn_info;
        if (establish_connection(&conn_info, ip, port) != 0) {
            /* 1️⃣ Échec de connexion → incrément fail_count */
            int idx = find_ip_index(ip, local_count, local_ips);
            if (idx >= 0) {
                ip_info_t *info = &ip_infos[idx];
                info->fail_count++;
                if (info->fail_count >= purge_threshold) {
                    /* 2️⃣ Purge de l’IP injoignable */
                    purge_ip(ip);
                    /* log the purge using a formatted string */
                    snprintf(buff,sizeof(buff),"[refres_dsm.c][broadcast] IP purged due to repeated failures: %s", ip);
                    Log(LOG_WARN, buff);
                }
            }
            snprintf(buff,sizeof(buff), "[refres_dsm.c][broadcast] Connexion échouée vers %s\n", ip);
            Log(LOG_ERR,buff);
            continue;
        }
        /* Réussite → réinitialiser fail_count */
        int idx = find_ip_index(ip, local_count, local_ips);
            if (idx >= 0) ip_infos[idx].fail_count = 0;
        if (cdsm_send_block(conn_info.sockfd, obuf, total) == 0) {
            /* Log minimal pour éviter l'encombrement */
        } else {
            snprintf(buff,sizeof(buff),"[refres_dsm.c][broadcast] envoi SHM erreur [%s]", strerror(errno));
            Log(LOG_ERR,buff); 
        }
        close(conn_info.sockfd);
    }
    if (local) free(local);
    for (int i=0; i<local_count; i++) free(local_ips[i]);
    free(local_ips);
    free(obuf);
    free(cipher);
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


