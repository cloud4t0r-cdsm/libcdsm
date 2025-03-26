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

extern int establish_connection(connection_info_t* , const char* , int );
extern void wait_for_jeton();
void send_shm_to_cluter_nodes(void* , size_t );
unsigned long calculate_crc32(const void *, size_t );
void* update_dsm(void* );

// Fonction pour envoyer les données de la mémoire partagée aux nœuds distants
void send_shm_to_cluter_nodes(void* data, size_t size) {
    connection_info_t conn_info;
    const char* ip = "127.0.0.1"; // Adresse IP du serveur (à remplacer)
    int port = 8080; // Port du serveur (à remplacer)

    // Établissement de la connexion
    if (establish_connection(&conn_info, ip, port) != 0) {
        return;
    }

    // Envoi des données
    ssize_t bytes_sent = 0;
    while (bytes_sent < size) {
        ssize_t chunk_size = send(conn_info.sockfd, (char*) data + bytes_sent, size - bytes_sent, 0);
        if (chunk_size == -1) {
            // Gérer l'erreur si l'envoi échoue
            perror("send");
            break;
        }
        bytes_sent += chunk_size;
    }

    if (bytes_sent != size) {
        printf("Erreur : Envoi incomplet. %zu octets envoyés sur %zu.\n", bytes_sent, size);
    } else {
        printf("Envoi réussi.\n");
    }

    // Fermeture de la connexion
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
                for (size_t i = 0; i < shm_info->shm_size; ++i) {
                    printf("%02x ", *(unsigned char*) shm_info->shm_ptr + i);
                }
                printf("\n");
            }

            wait_for_jeton();
            send_shm_to_cluter_nodes(shm_info->shm_ptr, shm_info->shm_size);
            previous_crc = current_crc;
        }

        // Pause pour éviter de consommer trop de CPU
        usleep(100000); // 100 ms
    }

    return NULL;
}


