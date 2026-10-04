/* conn_probe.c - sonde TCP minimale, pour S7 (cible D-1).
 *
 * Usage : conn_probe <ip> <port> <timeout_ms>
 * Sort avec 0 si la connexion TCP a ete ETABLIE, 1 sinon (refuse / timeout).
 *
 * Pourquoi un programme C et pas bash : le harnais tourne sous `unshare -Ur`
 * et la redirection /dev/tcp de bash n'y est pas fiable (blocage non borne,
 * dependance a la compilation de bash). Le point a verifier est precis :
 * "le listener de handshake repond-il sur une adresse qui n'est pas l'IP
 * locale du noeud ?" — seule une vraie tentative de connexion y repond.
 *
 * Le connect est non bloquant avec select(), donc le timeout est honore.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/select.h>

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s <ip> <port> <timeout_ms>\n", argv[0]);
        return 2;
    }
    int port = atoi(argv[2]);
    int timeout_ms = atoi(argv[3]);
    if (timeout_ms <= 0) timeout_ms = 2000;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == -1) return 2;

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof dst);
    dst.sin_family = AF_INET;
    dst.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, argv[1], &dst.sin_addr) != 1) { close(fd); return 2; }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags == -1) { close(fd); return 2; }
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    int r = connect(fd, (struct sockaddr *)&dst, sizeof dst);
    if (r == 0) { close(fd); return 0; }          /* etabli immediatement */
    if (errno != EINPROGRESS) { close(fd); return 1; }

    fd_set wf;
    FD_ZERO(&wf); FD_SET(fd, &wf);
    struct timeval tv;
    tv.tv_sec  = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    if (tv.tv_sec == 0 && tv.tv_usec == 0) tv.tv_sec = 1;

    int sel = select(fd + 1, NULL, &wf, NULL, &tv);
    if (sel <= 0) { close(fd); return 1; }         /* timeout */

    int err = 0;
    socklen_t len = sizeof err;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != -1 && err == 0) {
        close(fd);
        return 0;                                  /* connexion etablie */
    }
    close(fd);
    return 1;
}