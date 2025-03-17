#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <semaphore.h>
#include <pthread.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "cdsm_common.h"


extern int establish_connection(connection_info_t* , const char* , int );
void* receive_shm_from_cluter_nodes(size_t );
void* update_shm(void* ); 


// Fonction pour recevoir des données de la mémoire partagée distante
void* receive_shm_from_cluter_nodes(size_t size) {
    connection_info_t conn_info;
    const char* ip = "127.0.0.1"; // Adresse IP du serveur (à remplacer)
    int port = 8080; // Port du serveur (à remplacer)

    // Établissement de la connexion
    if (establish_connection(&conn_info, ip, port) != 0) {
        return NULL;
    }

    // Allocation de mémoire pour stocker les données reçues
    void* data = malloc(size);
    if (!data) {
        close(conn_info.sockfd);
        return NULL;
    }

    // Réception des données
    ssize_t bytes_received = recv(conn_info.sockfd, data, size, 0);
    if (bytes_received != size) {
        // Gérer l'erreur si la réception est incomplète ou échoue
        perror("recv");
        free(data);
        close(conn_info.sockfd);
        return NULL;
    }

    // Fermeture de la connexion
    close(conn_info.sockfd);

    return data;
}


// Fonction exécutée par le thread pour mettre à jour la mémoire partagée sur les noeuds distants

void* update_shm(void* arg) {
    cdsm_shm_info_t* shm_info = (cdsm_shm_info_t*) arg;
    void* new_shm_ptr = NULL; // Pointeur vers la mémoire partagée reçue

    while (!shm_info->stop_thread) {
        // Réception des données de la mémoire partagée distante
        new_shm_ptr = receive_shm_from_cluter_nodes(shm_info->shm_size);

        if (new_shm_ptr == NULL) {
            // Gérer l'erreur si la réception échoue
            perror("receive_shm_from_cluter_nodes");
            continue;
        }

        // Mise à jour de la mémoire partagée locale
        sem_wait(shm_info->shm_sem); // Attendre le sémaphore
        memcpy(shm_info->shm_ptr, new_shm_ptr, shm_info->shm_size);
        sem_post(shm_info->shm_sem); // Libérer le sémaphore

        // Libération de la mémoire reçue si nécessaire
        if (do_free_received_data) {
            free(new_shm_ptr);
        }

    }

    return NULL;
}


