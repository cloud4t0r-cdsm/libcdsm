#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>

// Structure pour passer les arguments aux threads
typedef struct {
    char ip[16];
    int port;
} scan_arg;

void* scan_port(void* arg) {
    scan_arg* sarg = (scan_arg*)arg;
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock == -1) {
        perror("socket");
        printf("Erreur socket pour %s\n", sarg->ip);
        free(arg); // N'oubliez pas de libérer la mémoire
        return NULL;
    }

    struct sockaddr_in serv_addr;
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(sarg->port);

    if (inet_pton(AF_INET, sarg->ip, &serv_addr.sin_addr) <= 0) {
        perror("inet_pton");
        printf("Erreur inet_pton pour %s\n", sarg->ip);
        close(sock);
        free(arg); // N'oubliez pas de libérer la mémoire
        return NULL;
    }

    struct timeval tv;
    tv.tv_sec = 2; // Timeout de 2 secondes
    tv.tv_usec = 0;

    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof tv);

    if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) == 0) {
        printf("Port %d est ouvert sur %s\n", sarg->port, sarg->ip);
    }
   /* else {
        if (errno == ETIMEDOUT) {
            printf("Timeout pour %s\n", sarg->ip);
        } else {
            perror("connect");
            printf("Erreur de connexion pour %s\n", sarg->ip);
        }
    }*/

    close(sock);
    free(arg); // N'oubliez pas de libérer la mémoire
    return NULL;
}

void generate_ips(const char *cidr, int port) {
    char ip[16];
    char mask[4];
    sscanf(cidr, "%[^/]/%s", ip, mask);

    int first_byte, second_byte, third_byte, fourth_byte;
    int cidr_mask = atoi(mask);

    sscanf(ip, "%d.%d.%d.%d", &first_byte, &second_byte, &third_byte, &fourth_byte);

    // Calcul du premier et dernier IP
    int first_ip = (first_byte << 24) + (second_byte << 16) + (third_byte << 8) + (fourth_byte & ((1 << (32 - cidr_mask)) - 1));
    int last_ip = (first_byte << 24) + (second_byte << 16) + (third_byte << 8) + ((1 << (32 - cidr_mask)) - 1);
    pthread_t threads[256];
    int thread_count = 0;
    for (int i = first_ip; i <= last_ip; i++) {
        char current_ip[16];
        sprintf(current_ip, "%d.%d.%d.%d",
                (i >> 24) & 0xFF,
                (i >> 16) & 0xFF,
                (i >> 8) & 0xFF,
                i & 0xFF);

        scan_arg* arg = malloc(sizeof(scan_arg));
        strcpy(arg->ip, current_ip);
        arg->port = port;

        pthread_t thread;
        pthread_create(&thread, NULL, scan_port, arg);
	threads[thread_count++] = thread;
    }
        // Attendre la fin de tous les threads
    for (int i = 0; i < thread_count; i++) {
        pthread_join(threads[i], NULL);
    }
}


/*int main(int argc, char *argv[]) {
    if (argc != 3) {
        printf("Usage: %s <cidr> <port>\n", argv[0]);
        return 1;
    }

    const char *cidr = argv[1];
    int port = atoi(argv[2]);

    generate_ips(cidr, port);

    return 0;
}*/

