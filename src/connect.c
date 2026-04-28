#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
#include "cdsm_common.h"

extern void Log(unsigned short int mode,char *message);
static __thread char buff[4096]; /* buffer de Logging thread-local */

int establish_connection(connection_info_t* , const char* , int );

// Fonction pour établir une connexion avec un nœud distant
int establish_connection(connection_info_t* conn_info, const char* ip, int port) {
    conn_info->sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (conn_info->sockfd == -1) {
        sprintf(buff,"[connect.c] Erreur socket [%s]", strerror(errno));
        Log(LOG_ERR,buff);
        return -1;
    }

    conn_info->server_addr.sin_family = AF_INET;
    conn_info->server_addr.sin_port = htons(port);
    inet_pton(AF_INET, ip, &conn_info->server_addr.sin_addr);

    if (connect(conn_info->sockfd, (struct sockaddr*) &conn_info->server_addr, sizeof(conn_info->server_addr)) == -1) {
        sprintf(buff,"[connect.c] Erreur connect [%s]", strerror(errno));
        Log(LOG_ERR,buff);
        close(conn_info->sockfd);
        return -1;
    }

    return 0;
}

