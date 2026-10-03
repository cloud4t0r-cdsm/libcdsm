#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/select.h>
#include <openssl/sha.h>
#include <openssl/opensslv.h>
#include <openssl/evp.h>
#include "cdsm_common.h"
#include "cdsm_crypto.h"
#include "cdsm_proto.h"

extern volatile int cdsm_global_stop;
extern const char *token;
extern int port; /* port de base cluster (données). Handshake utilise port+1 */
extern void Log(unsigned short int mode,char *message);
static __thread char buff[4096]; /* buffer de Logging thread-local */

/* Lecture bloquante jusqu'à `len` octets. Retourne 0 si tout est lu. */
static int read_exact(int fd, void *buf, size_t len) {
    unsigned char *p = (unsigned char *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t r = read(fd, p + got, len - got);
        if (r == 0) return -1;          /* EOF premature */
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

/* Écriture complète sur socket.
   MSG_NOSIGNAL : le client du handshake peut se déconnecter entre notre accept()
   et cette écriture (scan interrompu, pair arrêté). write() brut le tuerait par
   SIGPIPE et donc tuerait le nœud entier. */
static int write_exact(int fd, const void *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            if (w < 0 && (errno == EPIPE || errno == ECONNRESET)) errno = EPIPE;
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

/* Thread listener du handshake de decouverte (port+1).
 *
 * Protocole v2 :
 *   client -> serveur : [u32 version][16 nonce][16 iid_client]
 *   serveur -> client : [32 SHA256(nonce||token)][16 iid_serveur]
 *
 * Le token ne transite jamais en clair ; seule sa dérivation est observée.
 * L'iid permet à un pair de détecter qu'un pair connu a redémarré (voir
 * cdsm_peers_replace_locked). */
void* cdsm_handshake_listener_thread(void *arg) {
    cdsm_shm_info_t *shm_info = (cdsm_shm_info_t*)arg;
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd == -1) {
       snprintf(buff,sizeof(buff),"[handshaker.c] Erreur socket [%s]", strerror(errno));
       Log(LOG_ERR,buff);
       return NULL;
    }
    int opt=1; setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr; memset(&addr,0,sizeof(addr));
    addr.sin_family = AF_INET; addr.sin_addr.s_addr = INADDR_ANY; addr.sin_port = htons(port+1);
    if (bind(sockfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
       snprintf(buff,sizeof(buff),"[handshaker.c] Erreur bind [%s]", strerror(errno));
       Log(LOG_ERR,buff);
       close(sockfd);
       return NULL;
    }
    if (listen(sockfd, 16) < 0) {
       snprintf(buff,sizeof(buff),"[handshaker.c] Erreur listen [%s]", strerror(errno));
       Log(LOG_ERR,buff);
       close(sockfd);
       return NULL;
    }
    shm_info->handshake_listener_fd = sockfd;
    snprintf(buff,sizeof(buff),"[handshaker.c] Handshake v%d prêt sur %d.\n", CDSM_PROTO_VERSION, port+1);
    Log(LOG_INFO,buff);

    while (!cdsm_global_stop && !shm_info->stop_thread) {
        fd_set rfds; FD_ZERO(&rfds); FD_SET(sockfd, &rfds);
        struct timeval tv; tv.tv_sec = 1; tv.tv_usec = 0;
        int sel = select(sockfd+1, &rfds, NULL, NULL, &tv);
        if (sel <= 0) continue; // timeout/interrupt
        struct sockaddr_in caddr; socklen_t clen=sizeof(caddr);
        int cfd = accept(sockfd, (struct sockaddr*)&caddr, &clen);
        if (cfd < 0) {
            if (errno==EINTR) continue;
            snprintf(buff,sizeof(buff),"[handshaker.c] Erreur accept [%s]", strerror(errno));
            Log(LOG_ERR,buff);
            continue;
        }

        /* Timeout de lecture borne : un client qui se connecte puis se tait ne
           doit pas immobiliser ce thread (il borne la cadence de decouverte). */
        struct timeval rtv; rtv.tv_sec = 2; rtv.tv_usec = 0;
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &rtv, sizeof(rtv));

        uint32_t net_ver = 0;
        unsigned char nonce[16], peer_iid[CDSM_IID_SIZE];
        int valid = 1;

        if (read_exact(cfd, &net_ver, sizeof(net_ver)) != 0) {
            valid = 0;
        } else if (ntohl(net_ver) != (uint32_t)CDSM_PROTO_VERSION) {
            /* Protocole incompatible : on ferme sans repondre, le client
               abandonnera. Evolution incompatible assumee (cf. README). */
            snprintf(buff,sizeof(buff),
                     "[handshaker.c] Protocole incompatible (recu v%u, attendu v%d) — rejet\n",
                     ntohl(net_ver), CDSM_PROTO_VERSION);
            Log(LOG_WARN,buff);
            valid = 0;
        } else if (read_exact(cfd, nonce, sizeof(nonce)) != 0) {
            valid = 0;
        } else if (read_exact(cfd, peer_iid, sizeof(peer_iid)) != 0) {
            valid = 0;
        }

        if (valid && token) {
            unsigned char hash[32];
            if (cdsm_sha256_nonce_token(nonce, sizeof(nonce), token, hash) == 0) {
                unsigned char rsp[CDSM_HS_SERVER_SEND_SIZE];
                memcpy(rsp, hash, sizeof(hash));
                memcpy(rsp + sizeof(hash), cdsm_local_iid, CDSM_IID_SIZE);
                if (write_exact(cfd, rsp, sizeof(rsp)) != 0) {
                    snprintf(buff,sizeof(buff),"[handshaker.c] Erreur écriture réponse handshake [%s]", strerror(errno));
                    Log(LOG_ERR,buff);
                }
            }
        }
        close(cfd);
    }
    close(sockfd);
    shm_info->handshake_listener_fd = -1;
    return NULL;
}