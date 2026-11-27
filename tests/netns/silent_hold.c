/* silent_hold.c — client TCP muet pour le scénario R-2.
 *
 * Usage : silent_hold <ip> <port> <secondes>
 *
 * Se connecte au listener de données, n'envoie AUCUN octet, puis dort.
 * Avant R-2, le thread update_shm (unique) restait bloqué dans recv() sur
 * l'en-tête de cette connexion et gelait la réception de snapshots de tout le
 * nœud. Avec SO_RCVTIMEO, il abandonne après 5 s et reprend.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s <ip> <port> <secondes>\n", argv[0]);
        return 2;
    }
    const char *ip = argv[1];
    int port = atoi(argv[2]);
    int secs = atoi(argv[3]);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return 1; }

    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &a.sin_addr) != 1) {
        fprintf(stderr, "IP invalide: %s\n", ip);
        close(fd);
        return 1;
    }
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        fprintf(stderr, "connect %s:%d: %s\n", ip, port, strerror(errno));
        close(fd);
        return 1;
    }
    printf("connected %s:%d\n", ip, port);
    fflush(stdout);
    /* Muet : aucune écriture, aucune lecture. */
    if (secs > 0) sleep((unsigned)secs);
    close(fd);
    return 0;
}
