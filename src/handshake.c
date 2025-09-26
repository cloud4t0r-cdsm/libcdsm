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

extern volatile int cdsm_global_stop;
extern const char *token;
extern int port; /* port de base cluster (données). Handshake utilise port+1 */

void* cdsm_handshake_listener_thread(void *arg) {
    cdsm_shm_info_t *shm_info = (cdsm_shm_info_t*)arg;
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd == -1) { perror("[handshake-listener] socket"); return NULL; }
    int opt=1; setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr; memset(&addr,0,sizeof(addr));
    addr.sin_family = AF_INET; addr.sin_addr.s_addr = INADDR_ANY; addr.sin_port = htons(port+1);
    if (bind(sockfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { perror("[handshake-listener] bind"); close(sockfd); return NULL; }
    if (listen(sockfd, 16) < 0) { perror("[handshake-listener] listen"); close(sockfd); return NULL; }
    shm_info->handshake_listener_fd = sockfd;
    while (!cdsm_global_stop && !shm_info->stop_thread) {
        fd_set rfds; FD_ZERO(&rfds); FD_SET(sockfd, &rfds);
        struct timeval tv; tv.tv_sec = 1; tv.tv_usec = 0;
        int sel = select(sockfd+1, &rfds, NULL, NULL, &tv);
        if (sel <= 0) continue; // timeout/interrupt
        struct sockaddr_in caddr; socklen_t clen=sizeof(caddr);
        int cfd = accept(sockfd, (struct sockaddr*)&caddr, &clen);
        if (cfd < 0) { if (errno==EINTR) continue; perror("[handshake-listener] accept"); continue; }
        /* Protocole v2: lire un nonce de 16 octets puis renvoyer SHA256(nonce || token) (32 octets bruts) */
        unsigned char nonce[16];
        size_t need = sizeof(nonce);
        unsigned char *p = nonce;
        int aborted = 0;
        while (need > 0) {
            ssize_t r = read(cfd, p, need);
            if (r <= 0) { aborted = 1; break; }
            p += r; need -= (size_t)r;
        }
        if (!aborted && token) {
            unsigned char hash[SHA256_DIGEST_LENGTH];
#if defined(OPENSSL_VERSION_MAJOR) && OPENSSL_VERSION_MAJOR >= 3
            /* OpenSSL 3.x+: utiliser l'API EVP moderne pour éviter les warnings de dépréciation */
            EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
            if (mdctx) {
                if (EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL) == 1 &&
                    EVP_DigestUpdate(mdctx, nonce, sizeof(nonce)) == 1 &&
                    EVP_DigestUpdate(mdctx, token, strlen(token)) == 1) {
                    unsigned int outlen = 0;
                    if (EVP_DigestFinal_ex(mdctx, hash, &outlen) == 1 && outlen == SHA256_DIGEST_LENGTH) {
                        size_t sent = 0; while (sent < sizeof(hash)) {
                            ssize_t w = write(cfd, hash + sent, sizeof(hash) - sent);
                            if (w <= 0) break; sent += (size_t)w;
                        }
                    }
                }
                EVP_MD_CTX_free(mdctx);
            }
#else
            /* Fallback legacy (OpenSSL < 3.0) */
            SHA256_CTX ctx; SHA256_Init(&ctx);
            SHA256_Update(&ctx, nonce, sizeof(nonce));
            SHA256_Update(&ctx, token, strlen(token));
            SHA256_Final(hash, &ctx);
            size_t sent = 0; while (sent < sizeof(hash)) {
                ssize_t w = write(cfd, hash + sent, sizeof(hash) - sent);
                if (w <= 0) break; sent += (size_t)w;
            }
#endif
        }
        close(cfd);
    }
    close(sockfd);
    shm_info->handshake_listener_fd = -1;
    return NULL;
}
