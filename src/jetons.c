#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
#include "cdsm_common.h"

// Variables globales
extern int has_jeton;
extern char **open_ips;
extern int count;
extern const char *cidr;
extern volatile int cdsm_global_stop;
extern char *find_local_ip_in_network_cidr(const char *);

static int find_local_index() {
    if (!open_ips || count == 0) return -1;
    char *local = find_local_ip_in_network_cidr(cidr);
    if (!local) return -1;
    for (int i=0;i<count;i++) {
        if (strcmp(open_ips[i], local)==0) { free(local); return i; }
    }
    free(local);
    return -1;
}

// Fonction pour attendre la réception du jeton
static int elect_initial_token_holder() {
    if (!open_ips || count <= 1) {
        has_jeton = 1;
        printf("[jeton] Aucun/unique noeud détecté (count=%d) -> possession immédiate du jeton\n", count);
        return 1;
    }
    char *local = find_local_ip_in_network_cidr(cidr);
    if (!local) return 0;
    const char *min_ip = open_ips[0];
    for (int i=1;i<count;i++) if (strcmp(open_ips[i], min_ip) < 0) min_ip = open_ips[i];
    if (strcmp(local, min_ip)==0) {
        if (!has_jeton) {
            has_jeton = 1;
            /*printf("[jeton] Élu détenteur initial (IP minimale %s)\n", local);*/
        }
        free(local);
        return 1; // détient le jeton
    }
    free(local);
    return 0; // doit attendre
}

// Attente passive tant que le listener n'a pas attribué le jeton
static void wait_passive_for_token() {
    if (has_jeton) return;
    printf("[jeton] Attente passive d'obtention du jeton...\n");
    while (!has_jeton && !cdsm_global_stop) usleep(50000); // 50ms
}

// Thread listener permanent pour le jeton (port fixe 8081)
void* token_listener_thread(void *arg) {
    cdsm_shm_info_t *shm_info = (cdsm_shm_info_t*)arg;
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd == -1) { perror("[jeton-listener] socket"); return NULL; }
    int opt=1; setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr; memset(&addr,0,sizeof(addr));
    addr.sin_family = AF_INET; addr.sin_addr.s_addr = INADDR_ANY; addr.sin_port = htons(8081);
    if (bind(sockfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { perror("[jeton-listener] bind"); close(sockfd); return NULL; }
    if (listen(sockfd, 16) < 0) { perror("[jeton-listener] listen"); close(sockfd); return NULL; }
    shm_info->token_listener_fd = sockfd;
    printf("[jeton-listener] Écoute sur 8081 prête.\n");
    while (!cdsm_global_stop && !shm_info->stop_thread) {
        fd_set rfds; FD_ZERO(&rfds); FD_SET(sockfd, &rfds);
        struct timeval tv; tv.tv_sec = 1; tv.tv_usec = 0;
        int sel = select(sockfd+1, &rfds, NULL, NULL, &tv);
        if (sel <= 0) continue; // timeout/interruption
        struct sockaddr_in caddr; socklen_t clen=sizeof(caddr);
        int cfd = accept(sockfd, (struct sockaddr*)&caddr, &clen);
        if (cfd < 0) { if (errno==EINTR) continue; perror("[jeton-listener] accept"); continue; }
        char b;
        if (read(cfd, &b, 1) == 1 && b=='1') {
            has_jeton = 1;
            /*printf("Jeton reçu !\n");*/
        }
        close(cfd);
    }
    close(sockfd);
    shm_info->token_listener_fd = -1;
    return NULL;
}

void wait_for_jeton() {
    if (elect_initial_token_holder()) return;
    wait_passive_for_token();
}

// Fonction pour envoyer le jeton au prochain nœud de l'anneau
void release_jeton() {
    if (!open_ips || count <= 1) { has_jeton = 1; return; }
    int my_index = find_local_index();
    if (my_index < 0) { fprintf(stderr, "[jeton] Impossible de déterminer l'index local\n"); return; }
    if (count == 1) { /* single node cluster */
        has_jeton = 1; // on garde le jeton
        return;
    }
    int next = (my_index + 1) % count;
    if (next == my_index) { has_jeton = 1; return; }
    /*printf("[jeton] Préparation envoi jeton: local_index=%d next_index=%d total=%d\n", my_index, next, count);*/
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd == -1) { perror("socket"); return; }
    struct sockaddr_in server_addr; memset(&server_addr,0,sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(8081);
    if (inet_pton(AF_INET, open_ips[next], &server_addr.sin_addr) != 1) { perror("inet_pton"); close(sockfd); return; }
    if (connect(sockfd, (struct sockaddr*) &server_addr, sizeof(server_addr)) == -1) { perror("connect"); close(sockfd); return; }
    char buffer[1] = {'1'};
    if (send(sockfd, buffer, 1, 0) == 1) {
        /*printf("Jeton envoyé à %s (index %d -> %d)\n", open_ips[next], my_index, next);*/
        has_jeton = 0;
    } else {
        perror("send");
    }
    close(sockfd);
}

