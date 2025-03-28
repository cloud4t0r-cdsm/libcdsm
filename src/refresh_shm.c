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

extern void Log(unsigned short int mode,char *message);
extern int establish_connection(connection_info_t* , const char* , int );
extern char *find_local_ip_in_network_cidr(const char *);
void* receive_shm_from_cluter_nodes(cdsm_shm_info_t *); 
void* update_shm(void* ); 


// Fonction pour recevoir des données de la mémoire partagée distante
void* receive_shm_from_cluter_nodes(cdsm_shm_info_t *shm_info) {
    size_t size = shm_info->shm_size;
    int server_fd, client_fd;
    struct sockaddr_in address;
    int opt = 1;
    void* data = NULL;
    fd_set read_fds;
    struct timeval tv;
    char* local_ip = find_local_ip_in_network_cidr(cidr); // Récupération de l'IP
    ssize_t total_received = 0;

    if (!local_ip) {
        fprintf(stderr, "Aucune IP trouvée pour le CIDR\n");
        return NULL;
    }

    // Création du socket
    if ((server_fd = socket(AF_INET, SOCK_STREAM, 0)) == -1) {
        perror("socket failed");
        free(local_ip);
        return NULL;
    }

    // Configuration de l'adresse
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    
    // Conversion de l'IP locale en format réseau
    if (inet_pton(AF_INET, local_ip, &address.sin_addr) != 1) {
        perror("inet_pton");
        free(local_ip);
        close(server_fd);
        return NULL;
    }

    // Options du socket
    if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt))) {
        perror("setsockopt");
        free(local_ip);
        close(server_fd);
        return NULL;
    }

    // Bind spécifique à l'interface
    if (bind(server_fd, (struct sockaddr*)&address, sizeof(address)) < 0) {
        perror("bind failed");
        free(local_ip);
        close(server_fd);
        return NULL;
    }

    free(local_ip); // Libération de la mémoire

    // Mise en écoute des connexions entrantes
    if (listen(server_fd, 5) < 0) {
        perror("listen");
        close(server_fd);
        return NULL;
    }

    printf("En attente de connexions sur le port %d...\n", port);
   
     while (!shm_info->stop_thread) { // Accès sécurisé à la variable
           // Configuration du socket en non-bloquant
           int flags = fcntl(server_fd, F_GETFL, 0);
           fcntl(server_fd, F_SETFL, flags | O_NONBLOCK);

           // Attente avec timeout
           FD_ZERO(&read_fds);
           FD_SET(server_fd, &read_fds);
           tv.tv_sec = 10;  // Vérification chaque demi-seconde
           tv.tv_usec = 0;

        // Allocation de mémoire pour stocker les données reçues
        if ((data = malloc(size)) == NULL) {
           perror("malloc failed");
           close(client_fd);
           close(server_fd);
           return NULL;
           }

	Log(LOG_STD,"Select sur la connexion");
        int sel = select(server_fd + 1, &read_fds, NULL, NULL, &tv);
        if (sel < 0) {
            perror("select");
            break;
        } else if (sel == 0) { // Timeout
            continue;
        }

        // Acceptation de la connexion
	Log(LOG_STD,"Acceptation de la connexion");
        socklen_t addrlen = sizeof(address);
        client_fd = accept(server_fd, (struct sockaddr*)&address, &addrlen);
        if (client_fd < 0) {
            if (errno != EWOULDBLOCK) perror("accept");
            continue;
        }

	Log(LOG_STD,"Reception...");
	
        // Réception des données depuis le client
        while (total_received < size) {
            ssize_t received = recv(client_fd, data + total_received, size - total_received, 0);
            if (received <= 0) {  // Erreur ou fin de connexion
                perror("recv");
                free(data);
                data = NULL;
                break;
            }
            total_received += received;
        }
	close(client_fd);
	if (data && total_received == size) break; 
    }

    if (!total_received) {if (data) { free(data); data = NULL;}}
    else
       printf("Données reçues (%ld octets).\n", total_received);

	Log(LOG_STD,"Sortie receive_shm_from_cluter_nodes ");
    // Fermeture des sockets
    close(server_fd);
    return data;  // Retourne les données reçues au thread appelant
}


// Fonction exécutée par le thread pour mettre à jour la mémoire partagée sur les noeuds distants

void* update_shm(void* arg) {
    cdsm_shm_info_t* shm_info = (cdsm_shm_info_t*)arg;
    
    while (1) {
        // Vérification atomique de la condition de sortie
        pthread_mutex_lock(&shm_info->lock);
        if (shm_info->stop_thread) {
            pthread_mutex_unlock(&shm_info->lock);
            break;
        }
        pthread_mutex_unlock(&shm_info->lock);

        // Réception des données de la mémoire partagée distante
        void* new_shm_ptr = receive_shm_from_cluter_nodes(shm_info);
        
        // Mise à jour de la mémoire partagée locale
        if (new_shm_ptr) {
            sem_wait(shm_info->shm_sem);
            memcpy(shm_info->shm_ptr, new_shm_ptr, shm_info->shm_size);
            sem_post(shm_info->shm_sem);
            free(new_shm_ptr);
        }
    }
    return NULL;
}

