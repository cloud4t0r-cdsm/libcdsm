/* test_handshake_ratelimit — D-13, volet limite de débit du handshake.
 *
 * Le handshake de découverte répond à n'importe quel nonce : sans quota, un
 * attaquant présent dans le CIDR peut l'utiliser comme oracle de brute-force
 * en ligne à la cadence du réseau (chaque réponse se vérifie hors-ligne avec
 * un PBKDF2 de 600 000 tours par candidat). Le listener applique un quota de
 * fenêtre fixe par IP source.
 *
 * Oracle :
 *   1) les CDSM_HS_RATE_MAX premières requêtes de la fenêtre reçoivent la
 *      réponse de 48 octets ;
 *   2) la suivante n'en reçoit aucune (connexion acceptée puis fermée) ;
 *   3) le compteur d'observabilité stat_handshake_throttled a été incrémenté ;
 *   4) après la fenêtre, la source est de nouveau servie — ce n'est pas un
 *      bannissement définitif.
 *
 * Sans le correctif, l'étape 2 échoue : la 6e requête reçoit une réponse.
 *
 * Fenêtre et quota sont surchargés par l'environnement (2 s / 5 requêtes)
 * pour garder le test court. La fenêtre est alignée sur les secondes
 * monotones : le test attend le début d'une fenêtre avant d'envoyer sa
 * rafale, sinon il pourrait chevaucher une frontière et l'étape 2 passerait
 * pour une mauvaise raison.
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
#include "cdsm_common.h"
#include "cdsm_crypto.h"
#include "cdsm_proto.h"

#define LISTEN_PORT   9941   /* le listener ecoute port+1 */
#define RL_MAX        5
#define RL_WINDOW_S   2

extern void *cdsm_handshake_listener_thread(void *arg);

static void wait_window_start(unsigned window_s) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return;
    double frac = (double)(ts.tv_sec % window_s) + (double)ts.tv_nsec / 1e9;
    if (frac > 0.2) {
        double wait = (double)window_s - frac + 0.05;
        usleep((useconds_t)(wait * 1e6));
    }
}

/* Envoie une requête de handshake valide.
   -> 0 si la conversation TCP a eu lieu (réponse lue ou non, cf. *got),
     -1 si la connexion a échoué.
   *got = 1 si les 48 octets de réponse ont été lus. */
static int hs_request(int p, int wait_ready, int *got) {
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

    unsigned char req[CDSM_HS_CLIENT_SEND_SIZE];
    uint32_t ver = htonl((uint32_t)CDSM_PROTO_VERSION);
    memcpy(req, &ver, sizeof(ver));
    if (cdsm_generate_nonce(req + sizeof(ver)) != 0) { close(s); return -1; }
    memset(req + sizeof(ver) + CDSM_NONCE_WIRE_SIZE, 0, CDSM_IID_SIZE);

    size_t sent = 0;
    while (sent < sizeof(req)) {
        ssize_t w = send(s, req + sent, sizeof(req) - sent, MSG_NOSIGNAL);
        if (w <= 0) break;   /* refuse : la source a epuise son quota */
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
    *got = (need == 0);
    close(s);
    return 0;
}

int main(void) {
    token = "RATELIMIT";
    /* 8c : le listener se lie a l'IP locale du CIDR, pas a INADDR_ANY. */
    cidr  = "127.0.0.0/8";
    port  = LISTEN_PORT - 1;
    cdsm_global_stop = 0;

    setenv("CDSM_HS_RATE_MAX", "5", 1);
    setenv("CDSM_HS_RATE_WINDOW", "2", 1);

    cdsm_shm_info_t fake;
    memset(&fake, 0, sizeof(fake));
    fake.handshake_listener_fd = -1;

    pthread_t th;
    if (pthread_create(&th, NULL, cdsm_handshake_listener_thread, &fake) != 0) {
        printf("test_handshake_ratelimit : pthread_create echoue\n");
        return 1;
    }
    usleep(200000);              /* laisser le bind se faire */
    wait_window_start(RL_WINDOW_S);

    int ok = 1;

    /* 1) Les RL_MAX premieres requetes de la fenetre sont servies. */
    for (int i = 1; i <= RL_MAX; i++) {
        int got = 0;
        int r = hs_request(LISTEN_PORT, i == 1, &got);
        if (r != 0 || !got) {
            printf("test_handshake_ratelimit : FAIL requete %d/%d non servie\n", i, RL_MAX);
            ok = 0;
            break;
        }
    }

    /* 2) La suivante est refusee sans reponse. */
    if (ok) {
        int got = 0;
        int r = hs_request(LISTEN_PORT, 0, &got);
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
        int r = hs_request(LISTEN_PORT, 0, &got);
        if (r != 0 || !got) {
            printf("test_handshake_ratelimit : FAIL source non reprise apres la fenetre (bannissement definitif ?)\n");
            ok = 0;
        }
    }

    fake.stop_thread = 1;
    cdsm_global_stop = 1;
    pthread_join(th, NULL);

    /* 4) Le refus est compte pour le bilan d'observabilite (R-28). Lecture
       apres join : plus aucun thread n'ecrit le compteur. */
    if (ok && fake.stat_handshake_throttled < 1) {
        printf("test_handshake_ratelimit : FAIL compteur d'observabilite non incremente\n");
        ok = 0;
    }

    if (ok) {
        printf("test_handshake_ratelimit : PASS (quota %d/%d s, refus sans reponse, reprise apres fenetre)\n",
               RL_MAX, RL_WINDOW_S);
        return 0;
    }
    return 1;
}
