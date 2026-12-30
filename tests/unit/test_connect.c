/* test_connect.c — tests unitaires de src/connect.c (establish_connection)
 *
 * Couvre sans cluster :
 *  - succes sur un listener loopback ephemere (socket connecte, ferme proprement) ;
 *  - IP invalide (inet_pton) -> -1 ;
 *  - port ferme (ECONNREFUSED via select + SO_ERROR) -> -1 ;
 *  - CDSM_LAB_LOCAL_IP valide (bind source) et invalide (ignore, pas fatal) ;
 *  - CDSM_CONNECT_TIMEOUT_MS invalide/negatif -> retombe sur le defaut.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "cdsm_common.h"

extern int establish_connection(connection_info_t *, const char *, int);

static int fails = 0;
static void check(int cond, const char *label) {
    if (!cond) { printf("FAIL %s\n", label); fails++; }
}

/* Ouvre un listener 127.0.0.1:0 et renvoie le port (0 si echec). */
static int open_listener(int *out_fd) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 0;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) { close(fd); return 0; }
    if (listen(fd, 4) != 0) { close(fd); return 0; }
    socklen_t len = sizeof(a);
    if (getsockname(fd, (struct sockaddr *)&a, &len) != 0) { close(fd); return 0; }
    *out_fd = fd;
    return ntohs(a.sin_port);
}

int main(void) {
    cdsm_log_silent = 1;

    /* Succes : connexion acceptee sur loopback. */
    int lfd = -1;
    int port = open_listener(&lfd);
    check(port > 0, "listener loopback cree");
    if (port > 0) {
        connection_info_t ci;
        memset(&ci, 0, sizeof(ci));
        int rc = establish_connection(&ci, "127.0.0.1", port);
        check(rc == 0 && ci.sockfd >= 0, "establish_connection succes");
        if (rc == 0) {
            int afd = accept(lfd, NULL, NULL);
            check(afd >= 0, "accept cote listener");
            if (afd >= 0) {
                char c = 'x';
                ssize_t w = send(ci.sockfd, &c, 1, 0);
                check(w == 1, "envoi sur socket connecte");
                char r = 0;
                ssize_t rd = recv(afd, &r, 1, 0);
                check(rd == 1 && r == 'x', "reception sur socket accepte");
                close(afd);
            }
            close(ci.sockfd);
        }
        close(lfd);
    }

    /* IP invalide -> -1. */
    connection_info_t bad;
    memset(&bad, 0, sizeof(bad));
    check(establish_connection(&bad, "999.1.2.3", 9000) == -1, "IP invalide refusee");
    check(establish_connection(&bad, "pas-une-ip", 9000) == -1, "chaine non-IP refusee");

    /* Port ferme -> -1 (ECONNREFUSED). */
    int tfd = socket(AF_INET, SOCK_STREAM, 0);
    if (tfd >= 0) {
        struct sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        int closed_port = 0;
        if (bind(tfd, (struct sockaddr *)&a, sizeof(a)) == 0) {
            socklen_t len = sizeof(a);
            if (getsockname(tfd, (struct sockaddr *)&a, &len) == 0)
                closed_port = ntohs(a.sin_port);
        }
        close(tfd);
        if (closed_port > 0) {
            connection_info_t ci;
            memset(&ci, 0, sizeof(ci));
            check(establish_connection(&ci, "127.0.0.1", closed_port) == -1,
                  "port ferme refuse");
        }
    }

    /* Harnais loopback : IP source valide puis invalide (ignoree). */
    lfd = -1;
    port = open_listener(&lfd);
    if (port > 0) {
        setenv("CDSM_LAB_LOCAL_IP", "127.0.0.42", 1);
        connection_info_t ci;
        memset(&ci, 0, sizeof(ci));
        check(establish_connection(&ci, "127.0.0.1", port) == 0, "bind source valide OK");
        if (ci.sockfd >= 0) close(ci.sockfd);

        setenv("CDSM_LAB_LOCAL_IP", "pas-une-ip", 1);
        memset(&ci, 0, sizeof(ci));
        check(establish_connection(&ci, "127.0.0.1", port) == 0, "bind source invalide ignore");
        if (ci.sockfd >= 0) close(ci.sockfd);
        unsetenv("CDSM_LAB_LOCAL_IP");
        close(lfd);
    }

    /* Timeout invalide : ne doit pas empecher la connexion (defaut 800 ms). */
    lfd = -1;
    port = open_listener(&lfd);
    if (port > 0) {
        setenv("CDSM_CONNECT_TIMEOUT_MS", "-5", 1);
        connection_info_t ci;
        memset(&ci, 0, sizeof(ci));
        check(establish_connection(&ci, "127.0.0.1", port) == 0, "timeout negatif retombe au defaut");
        if (ci.sockfd >= 0) close(ci.sockfd);
        unsetenv("CDSM_CONNECT_TIMEOUT_MS");
        close(lfd);
    }

    if (fails) { printf("test_connect : %d FAIL\n", fails); return 1; }
    printf("test_connect : PASS\n");
    return 0;
}
