#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <zlib.h>
#include "cdsm_proto.h"

/* Le type de message est verifie a la reception : un header de type inconnu
   doit etre rejete explicitement plutot que traite comme un bloc SHM. */
static int msg_type_known(uint16_t type) {
    return type == (uint16_t)CDSM_MSG_SHM_BLOCK;
}

static int send_all(int fd, const void *buf, size_t len) {
    const unsigned char *p = buf; ssize_t w; size_t off=0;
    while (off < len) {
        /* MSG_NOSIGNAL : sans lui, l'écriture sur un socket dont le pair a
           fermé la connexion tue le processus par SIGPIPE. C'est un comportement
           normal en cluster distribué (le pair peut s'arrêter entre notre
           connexion et notre envoi), pas une erreur fatale : on veut un -1
           propre, pas un signal. release_jeton() utilisait deja MSG_NOSIGNAL. */
        w = send(fd, p+off, len-off, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno==EINTR) continue;
            if (errno==EPIPE || errno==ECONNRESET) { errno = EPIPE; }
            return -1;
        }
        if (w == 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int recv_all(int fd, void *buf, size_t len) {
    unsigned char *p = buf; ssize_t r; size_t off=0;
    while (off < len) {
        r = recv(fd, p+off, len-off, 0);
        if (r < 0) { if (errno==EINTR) continue; return -1; }
        /* EOF : renseigner errno, sinon l'appelant journalise un errno
           périmé (souvent 0, donc « Success ») sur une connexion coupée. */
        if (r == 0) { errno = ECONNRESET; return -1; }
        off += (size_t)r;
    }
    return 0;
}

int cdsm_send_block(int sockfd, const void *data, size_t len) {
    cdsm_msg_header_t hdr;
    hdr.magic = htonl(CDSM_PROTO_MAGIC);
    hdr.version = htons(CDSM_PROTO_VERSION);
    hdr.type = htons((uint16_t)CDSM_MSG_SHM_BLOCK);
    hdr.payload_len = htonl((uint32_t)len);
    hdr.crc32 = htonl(crc32(0L, (const unsigned char*)data, len));

    if (send_all(sockfd, &hdr, sizeof(hdr)) < 0) return -1;
    if (send_all(sockfd, data, len) < 0) return -1;
    return 0;
}

ssize_t cdsm_recv_block_max(int sockfd, void **out_data, size_t max_len) {
    cdsm_msg_header_t hdr;
    if (recv_all(sockfd, &hdr, sizeof(hdr)) < 0) return -1;
    if (ntohl(hdr.magic) != CDSM_PROTO_MAGIC) { errno = EPROTO; return -1; }
    if (ntohs(hdr.version) != CDSM_PROTO_VERSION) { errno = EPROTO; return -1; }
    if (!msg_type_known(ntohs(hdr.type))) { errno = EPROTO; return -1; }
    uint32_t payload_len = ntohl(hdr.payload_len);
    /* La borne n'est plus un 64 Mio codé en dur : elle doit couvrir ce qu'un
       pair légitime peut émettre pour CDSM_MAX_PLAIN_SIZE (voir
       CDSM_MAX_FRAME_SIZE dans cdsm_proto.h). */
    if (payload_len == 0 || (uint64_t)payload_len > (uint64_t)max_len) {
        errno = EINVAL;
        return -1;
    }
    void *buf = malloc(payload_len);
    if (!buf) return -1;
    if (recv_all(sockfd, buf, payload_len) < 0) { free(buf); return -1; }
    uint32_t expected_crc = ntohl(hdr.crc32);
    uint32_t actual_crc = crc32(0L, (const unsigned char*)buf, payload_len);
    if (expected_crc != actual_crc) { free(buf); errno = EBADMSG; return -1; }
    *out_data = buf;
    return (ssize_t)payload_len;
}

ssize_t cdsm_recv_block(int sockfd, void **out_data) {
    return cdsm_recv_block_max(sockfd, out_data, (size_t)CDSM_MAX_FRAME_SIZE);
}
