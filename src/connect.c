#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/select.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include "cdsm_common.h"

extern void Log(unsigned short int mode,char *message);
static __thread char buff[4096]; /* buffer de Logging thread-local */

/* Timeout par défaut du connect (ms), surchargeable via CDSM_CONNECT_TIMEOUT_MS.
   Cohérent avec le scan réseau (scanlan.c). */
#define CDSM_CONNECT_TIMEOUT_MS_DEFAULT 800

int establish_connection(connection_info_t* , const char* , int );

/* Lit le timeout connect depuis l'environnement (défaut 800 ms, borne [1, 600000]) */
static int connect_timeout_ms(void) {
    const char *v = getenv("CDSM_CONNECT_TIMEOUT_MS");
    if (v && *v) {
        char *end = NULL;
        long n = strtol(v, &end, 10);
        if (end != v && n > 0 && n <= 600000) return (int)n;
    }
    return CDSM_CONNECT_TIMEOUT_MS_DEFAULT;
}

// Fonction pour établir une connexion avec un nœud distant
void cdsm_lab_bind_source(int fd) {
    const char *ip = getenv("CDSM_LAB_LOCAL_IP");
    if (!ip || !*ip || fd < 0) return;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = 0;
    if (inet_pton(AF_INET, ip, &a.sin_addr) != 1) return;
    (void)bind(fd, (struct sockaddr *)&a, sizeof(a));
}

int establish_connection(connection_info_t* conn_info, const char* ip, int port) {
    conn_info->sockfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (conn_info->sockfd == -1) {
        snprintf(buff,sizeof(buff),"[connect.c] Erreur socket [%s]", strerror(errno));
        Log(LOG_ERR,buff);
        return -1;
    }
    /* Harnais loopback : IP source distincte par noeud (no-op ailleurs). */
    cdsm_lab_bind_source(conn_info->sockfd);

    memset(&conn_info->server_addr, 0, sizeof(conn_info->server_addr));
    conn_info->server_addr.sin_family = AF_INET;
    conn_info->server_addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &conn_info->server_addr.sin_addr) != 1) {
        snprintf(buff,sizeof(buff),"[connect.c] Erreur inet_pton pour %s", ip);
        Log(LOG_ERR,buff);
        close(conn_info->sockfd);
        return -1;
    }

    int timeout_ms = connect_timeout_ms();

    /* connect() non bloquant + select pour borner l'attente */
    int flags = fcntl(conn_info->sockfd, F_GETFL, 0);
    if (flags == -1) {
        snprintf(buff,sizeof(buff),"[connect.c] Erreur fcntl(F_GETFL) [%s]", strerror(errno));
        Log(LOG_ERR,buff);
        close(conn_info->sockfd);
        return -1;
    }
    if (fcntl(conn_info->sockfd, F_SETFL, flags | O_NONBLOCK) == -1) {
        snprintf(buff,sizeof(buff),"[connect.c] Erreur fcntl(O_NONBLOCK) [%s]", strerror(errno));
        Log(LOG_ERR,buff);
        close(conn_info->sockfd);
        return -1;
    }

    int r = connect(conn_info->sockfd, (struct sockaddr*)&conn_info->server_addr, sizeof(conn_info->server_addr));
    if (r != 0) {
        if (errno != EINPROGRESS) {
            snprintf(buff,sizeof(buff),"[connect.c] Erreur connect [%s] vers %s", strerror(errno), ip);
            Log(LOG_ERR,buff);
            close(conn_info->sockfd);
            return -1;
        }
        fd_set wf; FD_ZERO(&wf); FD_SET(conn_info->sockfd, &wf);
        struct timeval tv;
        tv.tv_sec  = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        int sel = select(conn_info->sockfd + 1, NULL, &wf, NULL, &tv);
        if (sel <= 0) {
            snprintf(buff,sizeof(buff),"[connect.c] Timeout connect (%d ms) vers %s", timeout_ms, ip);
            Log(LOG_ERR,buff);
            close(conn_info->sockfd);
            return -1;
        }
        int err = 0; socklen_t len = sizeof(err);
        if (getsockopt(conn_info->sockfd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) {
            snprintf(buff,sizeof(buff),"[connect.c] Erreur connect [%s] vers %s", strerror(err ? err : errno), ip);
            Log(LOG_ERR,buff);
            close(conn_info->sockfd);
            return -1;
        }
    }

    /* Retour en mode bloquant pour les send/recv qui suivent */
    fcntl(conn_info->sockfd, F_SETFL, flags);

    /* Timeouts send/recv (au moins 5 s pour ne pas tronquer un transfert légitime) */
    int io_ms = timeout_ms < 5000 ? 5000 : timeout_ms;
    struct timeval iotv;
    iotv.tv_sec  = io_ms / 1000;
    iotv.tv_usec = (io_ms % 1000) * 1000;
    setsockopt(conn_info->sockfd, SOL_SOCKET, SO_SNDTIMEO, &iotv, sizeof iotv);
    setsockopt(conn_info->sockfd, SOL_SOCKET, SO_RCVTIMEO, &iotv, sizeof iotv);

    return 0;
}
