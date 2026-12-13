/* test_handshake_ratelimit — D-13, volet limite de débit, et proto v6.
 *
 * Deux propriétés testées :
 *
 * 1) Un client qui ne prouve pas la PSK n'obtient AUCUNE réponse (le serveur
 *    vérifie tag_c avant de répondre : plus d'oracle handshake pour un
 *    non-membre, seulement un compteur).
 * 2) Le listener applique un quota de fenêtre fixe par IP source : au-delà,
 *    la connexion est acceptée puis fermée sans réponse ; le refus est compté
 *    (stat_handshake_throttled) et la source est resservie après la fenêtre.
 *
 * Sans le quota, l'étape « 6e requête » échoue : la requête reçoit une
 * réponse. Sans la vérification du tag, l'étape « tag invalide » échoue.
 *
 * Fenêtre et quota sont surchargés par l'environnement (1 s / 5 tentatives)
 * pour garder le test court. La fenêtre est alignée sur les secondes
 * monotones : le test attend le début d'une fenêtre avant chaque rafale.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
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

#define LISTEN_PORT   9941   /* le listener ecoute port+1 */
#define RL_MAX        5
#define RL_WINDOW_S   1

extern void *cdsm_handshake_listener_thread(void *arg);

static void wait_window_start(unsigned window_s) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return;
    double frac = (double)(ts.tv_sec % window_s) + (double)ts.tv_nsec / 1e9;
    if (frac > 0.1) {
        double wait = (double)window_s - frac + 0.05;
        usleep((useconds_t)(wait * 1e6));
    }
}

/* Envoie une requête de handshake v6.
   corrupt_tag : altère tag_c pour simuler un client sans PSK.
   -> 0 si la conversation TCP a eu lieu, -1 si la connexion a échoué.
   *got = 1 si les 80 octets de réponse ont été lus et tag_s valide. */
static int hs_request(int p, int wait_ready, int corrupt_tag, int *got) {
    *got = 0;
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;

    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(p);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);

    int rc = -1;
    int tries = wait_ready ? 50 : 1;
    for (int i = 0; i < tries; i++) {
        rc = connect(s, (struct sockaddr *)&a, sizeof(a));
        if (rc == 0) break;
        usleep(100000);   /* le listener n'est pas encore lie */
    }
    if (rc != 0) { close(s); return -1; }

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
        close(s);
        return -1;
    }
    if (corrupt_tag) tag_c[0] ^= 0x01;

    memcpy(req, &ver, sizeof(ver));
    memcpy(req + 4, eph_pub, sizeof(eph_pub));
    memcpy(req + 4 + sizeof(eph_pub), nonce, sizeof(nonce));
    memcpy(req + 4 + sizeof(eph_pub) + sizeof(nonce), cdsm_local_iid, CDSM_IID_SIZE);
    memcpy(req + 4 + sizeof(eph_pub) + sizeof(nonce) + CDSM_IID_SIZE, tag_c, sizeof(tag_c));

    size_t sent = 0;
    while (sent < sizeof(req)) {
        ssize_t w = send(s, req + sent, sizeof(req) - sent, MSG_NOSIGNAL);
        if (w <= 0) break;   /* refuse : quota epuise ou tag invalide */
        sent += (size_t)w;
    }

    unsigned char rsp[CDSM_HS_SERVER_SEND_SIZE];
    size_t need = sizeof(rsp);
    unsigned char *pr = rsp;
    while (need > 0) {
        ssize_t r = read(s, pr, need);
        if (r <= 0) break;
        pr += r; need -= (size_t)r;
    }
    close(s);

    if (need == 0 && !corrupt_tag) {
        /* Vérifie la preuve du serveur : le test ne doit pas passer sur un
           serveur qui répondrait n'importe quoi. */
        const unsigned char *eph_s = rsp;
        const unsigned char *iid_s = rsp + 32;
        const unsigned char *tag_s = rsp + 32 + CDSM_IID_SIZE;
        if (cdsm_hs_server_tag(eph_pub, nonce, cdsm_local_iid, tag_c,
                               eph_s, iid_s, tag_calc) == 0 &&
            CRYPTO_memcmp(tag_s, tag_calc, sizeof(tag_calc)) == 0) {
            *got = 1;
        }
    } else if (need == 0) {
        *got = 1;   /* le serveur a répondu à un tag invalide : à signaler */
    }
    OPENSSL_cleanse(eph_priv, sizeof(eph_priv));
    return 0;
}

int main(void) {
    token = "RATELIMIT";
    /* 8c : le listener se lie a l'IP locale du CIDR, pas a INADDR_ANY. */
    cidr  = "127.0.0.0/8";
    port  = LISTEN_PORT - 1;
    cdsm_global_stop = 0;

    setenv("CDSM_HS_RATE_MAX", "5", 1);
    setenv("CDSM_HS_RATE_WINDOW", "1", 1);

    cdsm_shm_info_t fake;
    memset(&fake, 0, sizeof(fake));
    fake.handshake_listener_fd = -1;

    pthread_t th;
    if (pthread_create(&th, NULL, cdsm_handshake_listener_thread, &fake) != 0) {
        printf("test_handshake_ratelimit : pthread_create echoue\n");
        return 1;
    }
    usleep(200000);              /* laisser le bind se faire */

    int ok = 1;

    /* 0) Client sans PSK : aucune réponse. */
    wait_window_start(RL_WINDOW_S);
    {
        int got = 0;
        int r = hs_request(LISTEN_PORT, 1, 1, &got);
        if (r != 0 || got) {
            printf("test_handshake_ratelimit : FAIL un tag invalide a recu une reponse (oracle ouvert)\n");
            ok = 0;
        }
    }

    /* 1) Les RL_MAX premieres requetes d'une fenetre fraiche sont servies. */
    if (ok) {
        sleep(RL_WINDOW_S + 1);   /* fenetre differente de celle du refus */
        wait_window_start(RL_WINDOW_S);
        for (int i = 1; i <= RL_MAX; i++) {
            int got = 0;
            int r = hs_request(LISTEN_PORT, 0, 0, &got);
            if (r != 0 || !got) {
                printf("test_handshake_ratelimit : FAIL requete %d/%d non servie\n", i, RL_MAX);
                ok = 0;
                break;
            }
        }
    }

    /* 2) La suivante est refusee sans reponse. */
    if (ok) {
        int got = 0;
        int r = hs_request(LISTEN_PORT, 0, 0, &got);
        if (r != 0) {
            printf("test_handshake_ratelimit : FAIL connexion de controle impossible\n");
            ok = 0;
        } else if (got) {
            printf("test_handshake_ratelimit : FAIL requete au-dela du quota servie (pas de limite)\n");
            ok = 0;
        }
    }

    /* 3) Apres la fenetre, la source est de nouveau servie. */
    if (ok) {
        sleep(RL_WINDOW_S + 1);
        int got = 0;
        int r = hs_request(LISTEN_PORT, 0, 0, &got);
        if (r != 0 || !got) {
            printf("test_handshake_ratelimit : FAIL source non reprise apres la fenetre (bannissement definitif ?)\n");
            ok = 0;
        }
    }

    fake.stop_thread = 1;
    cdsm_global_stop = 1;
    pthread_join(th, NULL);

    /* 4) Compteurs d'observabilite (R-28), lus apres join. */
    if (ok && fake.stat_handshake_throttled < 1) {
        printf("test_handshake_ratelimit : FAIL compteur de refus non incremente\n");
        ok = 0;
    }
    if (ok && fake.stat_handshake_tag_rejects < 1) {
        printf("test_handshake_ratelimit : FAIL compteur de tags invalides non incremente\n");
        ok = 0;
    }

    if (ok) {
        printf("test_handshake_ratelimit : PASS (tag invalide sans reponse, quota %d/%d s, reprise apres fenetre)\n",
               RL_MAX, RL_WINDOW_S);
        return 0;
    }
    return 1;
}
