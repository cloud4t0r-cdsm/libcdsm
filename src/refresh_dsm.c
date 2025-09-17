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

extern int establish_connection(connection_info_t* , const char* , int );
extern void wait_for_jeton();
extern void release_jeton();
void send_shm_to_cluter_nodes(void* , size_t );
unsigned long calculate_crc32(const void *, size_t );
void* update_dsm(void* );

// Fonction pour envoyer les données de la mémoire partagée aux nœuds distants
void send_shm_to_cluter_nodes(void* data, size_t size) {
    // Pour l'instant envoi à 127.0.0.1:port (TODO: itérer sur open_ips)
    connection_info_t conn_info;
    const char* ip = "127.0.0.1"; // Placeholder futur: chaque IP du cluster sauf soi
    int target_port = port; // Réutilisation du port réception pour simplifier
    if (establish_connection(&conn_info, ip, target_port) != 0) {
        return;
    }
    if (cdsm_send_block(conn_info.sockfd, data, size) != 0) {
        perror("cdsm_send_block");
    } else {
        printf("Bloc mémoire envoyé (%zu octets).\n", size);
    }
    close(conn_info.sockfd);
}

// Fonction pour calculer le checksum CRC32
unsigned long calculate_crc32(const void *data, size_t length) {
    return crc32(0, (const unsigned char *)data, length);
}

void* update_dsm(void* arg) {
    cdsm_shm_info_t* shm_info = (cdsm_shm_info_t*) arg;

    unsigned long previous_crc = 0;
    while (!shm_info->stop_thread) {
        sem_wait(shm_info->shm_sem); // Attendre le sémaphore pour accéder à la SHM
        unsigned long current_crc = calculate_crc32(shm_info->shm_ptr, shm_info->shm_size);
        sem_post(shm_info->shm_sem); // Libérer le sémaphore

        // Comparaison avec le checksum précédent
        if (current_crc != previous_crc) {
            printf("Changement détecté dans la mémoire partagée !\n");

            // Affichage des données (à adapter si nécessaire)
            if (shm_info->shm_size > 0) {
                printf("Nouveau contenu : ");
                unsigned char *p = (unsigned char*)shm_info->shm_ptr;
                size_t dump_len = shm_info->shm_size < 64 ? shm_info->shm_size : 64; // limiter affichage
                for (size_t i = 0; i < dump_len; ++i) {
                    printf("%02x ", p[i]);
                }
                if (dump_len < shm_info->shm_size) printf("...");
                printf("\n");
            }

            if (!cdsm_global_stop) {
                wait_for_jeton();
                if (!cdsm_global_stop) {
                    send_shm_to_cluter_nodes(shm_info->shm_ptr, shm_info->shm_size);
                    release_jeton();
                }
            }
            previous_crc = current_crc;
        }

        // Pause pour éviter de consommer trop de CPU
        usleep(100000); // 100 ms
    }

    return NULL;
}


