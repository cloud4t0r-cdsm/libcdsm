#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
#include "cdsm_common.h"

// Variable globale pour stocker le jeton
extern int has_jeton;

// Fonction pour attendre la réception du jeton
void wait_for_jeton() {
    int sockfd = -1, new_socket;
    struct sockaddr_in server_addr, client_addr;
    socklen_t client_len = sizeof(client_addr);
    char buffer[1];
    has_jeton = 0;
    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd == -1) { perror("socket"); return; }
    int opt=1; setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(8081);
    if (bind(sockfd, (struct sockaddr*) &server_addr, sizeof(server_addr)) < 0) { perror("bind"); close(sockfd); return; }
    if (listen(sockfd, 16) < 0) { perror("listen"); close(sockfd); return; }
    printf("En attente de réception du jeton...\n");
    while (!has_jeton && !cdsm_global_stop) {
        fd_set rfds; FD_ZERO(&rfds); FD_SET(sockfd, &rfds);
        struct timeval tv; tv.tv_sec = 1; tv.tv_usec = 0;
        int sel = select(sockfd+1, &rfds, NULL, NULL, &tv);
        if (sel <= 0) continue; // timeout ou interruption
        new_socket = accept(sockfd, (struct sockaddr*) &client_addr, &client_len);
        if (new_socket < 0) { if (errno==EINTR) continue; perror("accept"); continue; }
        if (read(new_socket, buffer, 1) > 0 && buffer[0]=='1') { has_jeton = 1; printf("Jeton reçu !\n"); }
        close(new_socket);
    }
    close(sockfd);
}

// Fonction pour envoyer le jeton au prochain nœud
void release_jeton() {
    int sockfd;
    struct sockaddr_in server_addr;
    char buffer[1] = {'1'}; // Jeton à envoyer

    // Boucle pour essayer d'envoyer le jeton à chaque nœud
    for (int i = 0; i < count; ++i) {
        // Établissement de la connexion avec le prochain nœud
        sockfd = socket(AF_INET, SOCK_STREAM, 0);
        if (sockfd == -1) {
            perror("socket");
            continue;
        }

        server_addr.sin_family = AF_INET;
        server_addr.sin_port = htons(8081); // Port pour envoyer le jeton
        inet_pton(AF_INET, open_ips[i], &server_addr.sin_addr);

        if (connect(sockfd, (struct sockaddr*) &server_addr, sizeof(server_addr)) == -1) {
            perror("connect");
            close(sockfd);
            continue;
        }

        // Envoi du jeton
        if (send(sockfd, buffer, 1, 0) == 1) {
            printf("Jeton envoyé à %s\n", open_ips[i]);
            has_jeton = 0; // Réinitialisation du flag
            close(sockfd);
            return;
        }

        close(sockfd);
    }

    printf("Impossible d'envoyer le jeton à aucun nœud.\n");
}

