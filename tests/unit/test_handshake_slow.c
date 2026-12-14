/* test_handshake_slow — HS-1 : deadline absolue et concurrence du handshake.
 *
 * Deux propriétés de la relecture v7 :
 *
 * 1) Un client qui arrose sa connexion octet par octet (slowloris) ne peut
 *    pas retenir le listener au-delà de la deadline absolue fixée à
 *    l'accept(). L'ancien code réarmait SO_RCVTIMEO à chaque read() partiel :
 *    1 octet toutes les 50 ms gardait la connexion ouverte indéfiniment.
 * 2) Un client lent en cours ne bloque pas un handshake valide concurrent :
 *    le listener sert plusieurs emplacements dans la même boucle poll().
 *
 * Timeout surchargé à 1 s par CDSM_HS_READ_TIMEOUT_MS ; quota large pour que
 * le test ne heurte pas la limite de débit (testée séparément).
 *
 * Contre-preuve : avec une lecture bloquante réarmée par read(), le client
 * lent reste ouvert > 3 s (échec 1) et le handshake valide attend la fin du
 * client lent ~1 s (échec 2).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/time.h>
#include <time.h>
#include <openssl/crypto.h>
#include "cdsm_common.h"
#include "cdsm_crypto.h"
#include "cdsm_proto.h"

#define LISTEN_PORT 9942   /* le listener ecoute port+1 */
#define READ_TIMEOUT_MS 1000

extern void *cdsm_handshake_listener_thread(void *arg);

static double mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static int connect_listener(int p, int tries) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(p);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    for (int i = 0; i < tries; i++) {
        int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (s < 0) return -1;
        if (connect(s, (struct sockaddr *)&a, sizeof(a)) == 0) return s;
        close(s);
        usleep(100000);
    }
    return -1;
}

/* Handshake v7 valide : envoie la requete, verifie tag_s, mesure la duree
   entre le debut du connect et la reponse complete. *got=1 si reponse valide. */
static int valid_handshake(double *elapsed_ms, int *got) {
    *got = 0;
    double t0 = mono_ms();
    int s = connect_listener(LISTEN_PORT, 50);
    if (s < 0) return -1;
    struct timeval tv;
    tv.tv_sec = 2; tv.tv_usec = 0;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    unsigned char eph_priv[32], eph_pub[32], nonce[16], tag_c[32], tag_calc[32];
    unsigned char req[CDSM_HS_CLIENT_SEND_SIZE];
    uint32_t ver = htonl((uint32_t)CDSM_PROTO_VERSION);
    if (cdsm_x25519_keypair(eph_priv, eph_pub) != 0 ||
        cdsm_generate_nonce(nonce) != 0 ||
        cdsm_hs_client_tag(eph_pub, nonce, cdsm_local_iid, tag_c) != 0) {
        OPENSSL_cleanse(eph_priv, sizeof(eph_priv));
        close(s);
        return -1;
    }
    memcpy(req, &ver, sizeof(ver));
    memcpy(req + 4, eph_pub, sizeof(eph_pub));
    memcpy(req + 4 + sizeof(eph_pub), nonce, sizeof(nonce));
    memcpy(req + 4 + sizeof(eph_pub) + sizeof(nonce), cdsm_local_iid, CDSM_IID_SIZE);
    memcpy(req + 4 + sizeof(eph_pub) + sizeof(nonce) + CDSM_IID_SIZE, tag_c, sizeof(tag_c));

    size_t sent = 0;
    while (sent < sizeof(req)) {
        ssize_t w = send(s, req + sent, sizeof(req) - sent, MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) { OPENSSL_cleanse(eph_priv, sizeof(eph_priv)); close(s); return -1; }
        sent += (size_t)w;
    }
    unsigned char rsp[CDSM_HS_SERVER_SEND_SIZE];
    size_t need = sizeof(rsp);
    unsigned char *pr = rsp;
    while (need > 0) {
        ssize_t r = read(s, pr, need);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        pr += r; need -= (size_t)r;
    }
    close(s);
    if (need == 0) {
        const unsigned char *eph_s = rsp;
        const unsigned char *iid_s = rsp + 32;
        const unsigned char *tag_s = rsp + 32 + CDSM_IID_SIZE;
        if (cdsm_hs_server_tag(eph_pub, nonce, cdsm_local_iid, tag_c,
                               eph_s, iid_s, tag_calc) == 0 &&
            CRYPTO_memcmp(tag_s, tag_calc, sizeof(tag_calc)) == 0)
            *got = 1;
    }
    OPENSSL_cleanse(eph_priv, sizeof(eph_priv));
    if (elapsed_ms) *elapsed_ms = mono_ms() - t0;
    return 0;
}

int main(void) {
    token = "SLOWHANDSHAKE";
    cidr  = "127.0.0.0/8";
    port  = LISTEN_PORT - 1;
    cdsm_global_stop = 0;

    char buf[32];
    snprintf(buf, sizeof(buf), "%d", READ_TIMEOUT_MS);
    setenv("CDSM_HS_READ_TIMEOUT_MS", buf, 1);
    setenv("CDSM_HS_RATE_MAX", "100", 1);
    setenv("CDSM_HS_RATE_WINDOW", "10", 1);

    cdsm_shm_info_t fake;
    memset(&fake, 0, sizeof(fake));
    fake.handshake_listener_fd = -1;

    pthread_t th;
    if (pthread_create(&th, NULL, cdsm_handshake_listener_thread, &fake) != 0) {
        printf("test_handshake_slow : pthread_create echoue\n");
        return 1;
    }
    usleep(200000);   /* laisser le bind se faire */

    int fails = 0;

    /* 1) Slowloris : un octet toutes les 50 ms, la deadline (1 s) doit couper
          la connexion bien avant la fin de la boucle (3 s). */
    int s = connect_listener(LISTEN_PORT, 50);
    if (s < 0) {
        printf("test_handshake_slow : FAIL connexion impossible\n");
        fails++;
    } else {
        double t0 = mono_ms();
        int closed_ms = -1;
        for (int i = 0; i < 60; i++) {   /* 60 x 50 ms = 3 s */
            ssize_t w = send(s, "x", 1, MSG_NOSIGNAL);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) { closed_ms = (int)(mono_ms() - t0); break; }
            char c;
            ssize_t r = recv(s, &c, 1, MSG_DONTWAIT);
            if (r == 0) { closed_ms = (int)(mono_ms() - t0); break; }
            if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                closed_ms = (int)(mono_ms() - t0);
                break;
            }
            usleep(50000);
        }
        close(s);
        if (closed_ms < 0) {
            printf("test_handshake_slow : FAIL client lent toujours ouvert apres 3 s (deadline ignoree)\n");
            fails++;
        } else if (closed_ms > READ_TIMEOUT_MS + 1000) {
            printf("test_handshake_slow : FAIL deadline depassee (%d ms pour %d ms)\n",
                   closed_ms, READ_TIMEOUT_MS);
            fails++;
        }
    }

    /* 2) Concurrence : un client lent est accepte et retenu ; un handshake
          valide doit etre servi immediatement, pas apres la deadline. */
    int slow = connect_listener(LISTEN_PORT, 50);
    if (slow < 0) {
        printf("test_handshake_slow : FAIL connexion lente impossible\n");
        fails++;
    } else {
        if (send(slow, "x", 1, MSG_NOSIGNAL) != 1) {
            printf("test_handshake_slow : FAIL envoi octet initial\n");
            fails++;
        }
        usleep(150000);   /* laisser le listener accepter le client lent */
        double elapsed = 0;
        int got = 0;
        if (valid_handshake(&elapsed, &got) != 0 || !got) {
            printf("test_handshake_slow : FAIL handshake valide non servi pendant le client lent\n");
            fails++;
        } else if (elapsed > 600.0) {
            printf("test_handshake_slow : FAIL handshake valide retarde par le client lent (%.0f ms)\n",
                   elapsed);
            fails++;
        }
        close(slow);
    }

    fake.stop_thread = 1;
    cdsm_global_stop = 1;
    pthread_join(th, NULL);

    if (fails) {
        printf("test_handshake_slow : %d FAIL\n", fails);
        return 1;
    }
    printf("test_handshake_slow : PASS (deadline absolue respectee, handshake concurrent servi)\n");
    return 0;
}
