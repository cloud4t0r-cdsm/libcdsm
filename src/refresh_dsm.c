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
extern cdsm_shm_info_t* cdsm_current_instance; /* instance globale */

extern volatile int cdsm_global_stop; /* drapeau d'arrêt défini ailleurs */

extern int establish_connection(connection_info_t* , const char* , int );
extern void wait_for_jeton();
extern void release_jeton();
extern char *find_local_ip_in_network_cidr(const char *);
static void broadcast_shm_to_cluster(void* data, size_t size);
void cdsm_flush_pending_init();
unsigned long calculate_crc32(const void *, size_t );
void* update_dsm(void* );

// Nouvelle fonction : diffusion à tous les noeuds connus sauf soi
static void broadcast_shm_to_cluster(void* data, size_t size) {
    if (!open_ips || count == 0) {
        printf("[broadcast] Aucun noeud découvert -> diffusion ignorée.\n");
        return;
    }
    char *local = find_local_ip_in_network_cidr(cidr);
    int success = 0, attempts = 0;
    cdsm_shm_info_t *inst = cdsm_current_instance; // utiliser epoch
    unsigned long long epoch = inst ? inst->shm_epoch : 0ULL;
    // Construire buffer: [epoch(8)][crc32(4)][payload]
    unsigned long crc = calculate_crc32(data, size);
    size_t total = sizeof(unsigned long long) + sizeof(uint32_t) + size;
    unsigned char *obuf = malloc(total);
    if (!obuf) { if (local) free(local); return; }
    memcpy(obuf, &epoch, sizeof(unsigned long long));
    memcpy(obuf + sizeof(unsigned long long), &crc, sizeof(uint32_t));
    memcpy(obuf + sizeof(unsigned long long) + sizeof(uint32_t), data, size);
    for (int i=0; i<count; ++i) {
        const char *ip = open_ips[i];
        if (local && strcmp(local, ip)==0) continue; // ne pas s'auto-envoyer
        attempts++;
        connection_info_t conn_info;
        if (establish_connection(&conn_info, ip, port) != 0) {
            fprintf(stderr, "[broadcast] Connexion échouée vers %s\n", ip);
            continue;
        }
        if (cdsm_send_block(conn_info.sockfd, obuf, total) == 0) {
            printf("[broadcast] SHM envoyée à %s (epoch=%llu, crc32=0x%08lx, %zu octets payload)\n", ip, (unsigned long long)epoch, (unsigned long)crc, size);
            success++;
        } else {
            perror("cdsm_send_block");
        }
        close(conn_info.sockfd);
    }
    if (local) free(local);
    free(obuf);
    printf("[broadcast] Terminé: %d/%d succès.\n", success, attempts);
}

// Fonction pour calculer le checksum CRC32
unsigned long calculate_crc32(const void *data, size_t length) {
    return crc32(0, (const unsigned char *)data, length);
}

void* update_dsm(void* arg) {
    cdsm_shm_info_t* shm_info = (cdsm_shm_info_t*) arg;

    unsigned long previous_crc = 0;
    while (!shm_info->stop_thread) {
        sem_wait(shm_info->shm_sem);
        unsigned long current_crc = calculate_crc32(shm_info->shm_ptr, shm_info->shm_size);
        if (!previous_crc) previous_crc = current_crc;
        sem_post(shm_info->shm_sem);

        int changed = (current_crc != previous_crc);
        if (changed) {
            printf("Changement détecté dans la mémoire partagée !\n");
            if (shm_info->shm_size > 0) {
                printf("Nouveau contenu : ");
                unsigned char *p = (unsigned char*)shm_info->shm_ptr;
                size_t dump_len = shm_info->shm_size < 64 ? shm_info->shm_size : 64;
                for (size_t i = 0; i < dump_len; ++i) printf("%02x ", p[i]);
                if (dump_len < shm_info->shm_size) printf("...");
                printf("\n");
            }
        }

        if (!cdsm_global_stop && count > 1) {
            wait_for_jeton(); // circulation régulière
            if (!cdsm_global_stop) {
                // Si première mutation utile, enqueuer tous les pairs non encore initialisés (si SHM réellement non vide)
                if (changed && !shm_info->initial_populate_done) {
                    int shm_non_vide = 0;
                    unsigned char *p = (unsigned char*)shm_info->shm_ptr;
                    for (size_t bi=0; bi < shm_info->shm_size; ++bi) { if (p[bi] != 0) { shm_non_vide = 1; break; } }
                    if (shm_non_vide && open_ips && count > 1) {
                        char *local = find_local_ip_in_network_cidr(cidr);
                        for (int i=0;i<count;i++) {
                            if (local && strcmp(open_ips[i], local)==0) continue;
                            cdsm_enqueue_pending_init(open_ips[i]);
                        }
                        if (local) free(local);
                        shm_info->initial_populate_done = 1;
                    }
                }
                // Flush des initialisations en attente avant éventuelle diffusion de changement
                cdsm_flush_pending_init();
                if (changed) {
                    // Incrémenter epoch avant diffusion
                    pthread_mutex_lock(&shm_info->lock);
                    shm_info->shm_epoch++;
                    pthread_mutex_unlock(&shm_info->lock);
                    broadcast_shm_to_cluster(shm_info->shm_ptr, shm_info->shm_size);
                    previous_crc = current_crc; // seulement après envoi
                }
                release_jeton();
            }
        } else if (changed) {
            previous_crc = current_crc; // single node: juste mettre à jour
        }

        usleep(100000); // 100 ms
    }

    return NULL;
}


