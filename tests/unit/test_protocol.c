/* test_protocol.c — Tests unitaires de src/protocol.c
 *
 * Cible D-4 (SIGPIPE) et la validation du header de frame.
 *
 *   ./test_protocol [verbose]
 *
 * Le test SIGPIPE est le point important : avant le correctif, cdsm_send_block
 * écrivait sans MSG_NOSIGNAL, donc écrire sur un socket dont le pair a fermé
 * tuait le processus par SIGPIPE. Ici on provoque exactement cette situation et
 * on vérifie que le processus SURVIT et que l'appel renvoie -1.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include "cdsm_proto.h"

static int pass = 0, fail = 0, verbose = 0;

static void check(int cond, const char *name, const char *detail) {
    if (cond) { pass++; if (verbose) printf("  PASS %s\n", name); }
    else      { fail++; printf("  FAIL %s%s%s\n", name, detail?": ":"", detail?detail:""); }
}

/* ------------------------------------------------------------------ */
/* D-4 : SIGPIPE sur socket dont le pair a ferme la connexion.         */
/* ------------------------------------------------------------------ */
static volatile sig_atomic_t sigpipe_seen = 0;
static void on_sigpipe(int sig) { (void)sig; sigpipe_seen++; }

static void test_sigpipe_survivant(void) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        fail++;
        printf("  FAIL socketpair: %s\n", strerror(errno));
        return;
    }
    /* Le pair ferme : notre premiere ecriture recevra EPIPE / SIGPIPE. */
    close(sv[1]);

    /* Si le processus meurt sur SIGPIPE, on ne revenue jamais ici. On installe
       aussi un handler qui compterait les occurrences, pour distinguer
       « ignore par MSG_NOSIGNAL » de « rattrape par un handler ». */
    sigpipe_seen = 0;
    struct sigaction sa, old;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigpipe;
    sigaction(SIGPIPE, &sa, &old);

    char payload[256];
    memset(payload, 'x', sizeof(payload));
    int rc = cdsm_send_block(sv[0], payload, sizeof(payload));

    sigaction(SIGPIPE, &old, NULL);

    check(rc == -1, "D-4 send_block renvoie -1 sur pair ferme", NULL);
    check(sigpipe_seen == 0, "D-4 aucun SIGPIPE delegue au processus",
          sigpipe_seen ? "SIGPIPE a ete delivre au handler" : NULL);

    /* On est toujours vivant : c'est le point. */
    check(1, "D-4 le processus a survecu a l'ecriture sur socket ferme", NULL);

    close(sv[0]);
}

/* ------------------------------------------------------------------ */
/* Aller-retour complet sur socketpair.                                 */
/* ------------------------------------------------------------------ */
static void test_roundtrip(void) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        fail++; printf("  FAIL socketpair: %s\n", strerror(errno)); return;
    }

    unsigned char payload[1024];
    for (size_t i = 0; i < sizeof(payload); i++) payload[i] = (unsigned char)(i * 7);

    if (cdsm_send_block(sv[0], payload, sizeof(payload)) != 0) {
        fail++; printf("  FAIL send: %s\n", strerror(errno));
        close(sv[0]); close(sv[1]); return;
    }
    void *got = NULL;
    ssize_t n = cdsm_recv_block(sv[1], &got);
    check(n == (ssize_t)sizeof(payload), "aller-retour : taille correcte", NULL);
    check(got && memcmp(got, payload, sizeof(payload)) == 0,
          "aller-retour : contenu intact", NULL);
    free(got);
    close(sv[0]); close(sv[1]);
}

/* ------------------------------------------------------------------ */
/* Rejet des versions et types de message incompatibles.              */
/* ------------------------------------------------------------------ */
static void test_header_rejete(void) {
    /* magic incorrect */
    {
        int sv[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
        cdsm_msg_header_t h;
        h.magic = htonl(0xDEADBEEF);
        h.version = htons(CDSM_PROTO_VERSION);
        h.type = htons((uint16_t)CDSM_MSG_SHM_BLOCK);
        h.payload_len = htonl(4);
        h.crc32 = 0;
        if (send(sv[0], &h, sizeof(h), MSG_NOSIGNAL) == (ssize_t)sizeof(h)) {
            void *out = NULL;
            errno = 0;
            ssize_t r = cdsm_recv_block(sv[1], &out);
            check(r == -1 && errno == EPROTO, "header : magic invalide rejete (EPROTO)", NULL);
            free(out);
        }
        close(sv[0]); close(sv[1]);
    }
    /* version de protocole differente */
    {
        int sv[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
        cdsm_msg_header_t h;
        h.magic = htonl(CDSM_PROTO_MAGIC);
        h.version = htons((uint16_t)(CDSM_PROTO_VERSION + 1));
        h.type = htons((uint16_t)CDSM_MSG_SHM_BLOCK);
        h.payload_len = htonl(4);
        h.crc32 = 0;
        if (send(sv[0], &h, sizeof(h), MSG_NOSIGNAL) == (ssize_t)sizeof(h)) {
            void *out = NULL;
            errno = 0;
            ssize_t r = cdsm_recv_block(sv[1], &out);
            check(r == -1 && errno == EPROTO, "header : version incompatible rejete (EPROTO)", NULL);
            free(out);
        }
        close(sv[0]); close(sv[1]);
    }
    /* type de message inconnu */
    {
        int sv[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
        cdsm_msg_header_t h;
        h.magic = htonl(CDSM_PROTO_MAGIC);
        h.version = htons(CDSM_PROTO_VERSION);
        h.type = htons((uint16_t)999);
        h.payload_len = htonl(4);
        h.crc32 = 0;
        if (send(sv[0], &h, sizeof(h), MSG_NOSIGNAL) == (ssize_t)sizeof(h)) {
            void *out = NULL;
            errno = 0;
            ssize_t r = cdsm_recv_block(sv[1], &out);
            check(r == -1 && errno == EPROTO, "header : type inconnu rejete (EPROTO)", NULL);
            free(out);
        }
        close(sv[0]); close(sv[1]);
    }
    /* payload_len nul et payload_len aberrant */
    {
        int sv[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
        cdsm_msg_header_t h;
        h.magic = htonl(CDSM_PROTO_MAGIC);
        h.version = htons(CDSM_PROTO_VERSION);
        h.type = htons((uint16_t)CDSM_MSG_SHM_BLOCK);
        h.payload_len = 0;
        h.crc32 = 0;
        if (send(sv[0], &h, sizeof(h), MSG_NOSIGNAL) == (ssize_t)sizeof(h)) {
            void *out = NULL;
            errno = 0;
            ssize_t r = cdsm_recv_block(sv[1], &out);
            check(r == -1 && errno == EINVAL, "header : payload_len=0 rejete (EINVAL)", NULL);
            free(out);
        }
        close(sv[0]); close(sv[1]);
    }
    {
        int sv[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
        cdsm_msg_header_t h;
        h.magic = htonl(CDSM_PROTO_MAGIC);
        h.version = htons(CDSM_PROTO_VERSION);
        h.type = htons((uint16_t)CDSM_MSG_SHM_BLOCK);
        h.payload_len = htonl(0xFFFFFFFFu);
        h.crc32 = 0;
        if (send(sv[0], &h, sizeof(h), MSG_NOSIGNAL) == (ssize_t)sizeof(h)) {
            void *out = NULL;
            errno = 0;
            ssize_t r = cdsm_recv_block(sv[1], &out);
            check(r == -1 && errno == EINVAL, "header : payload_len aberrant rejete (EINVAL)", NULL);
            free(out);
        }
        close(sv[0]); close(sv[1]);
    }
}

/* CRC corrompu : le tag GCM protege le contenu chiffre, mais le header de
   transport a aussi son propre controle. */
static void test_crc_corrompu(void) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        fail++; printf("  FAIL socketpair\n"); return;
    }
    unsigned char payload[64];
    memset(payload, 0xAB, sizeof(payload));
    cdsm_send_block(sv[0], payload, sizeof(payload));

    /* On detourne le CRC en ecrivant le header a la main. */
    close(sv[1]);
    int sv2[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv2);
    cdsm_msg_header_t h;
    h.magic = htonl(CDSM_PROTO_MAGIC);
    h.version = htons(CDSM_PROTO_VERSION);
    h.type = htons((uint16_t)CDSM_MSG_SHM_BLOCK);
    h.payload_len = htonl((uint32_t)sizeof(payload));
    h.crc32 = htonl(0xDEADBEEF);   /* faux CRC */
    if (send(sv2[0], &h, sizeof(h), MSG_NOSIGNAL) == (ssize_t)sizeof(h)) {
        if (send(sv2[0], payload, sizeof(payload), MSG_NOSIGNAL) == (ssize_t)sizeof(payload)) {
            void *out = NULL;
            errno = 0;
            ssize_t r = cdsm_recv_block(sv2[1], &out);
            check(r == -1 && errno == EBADMSG, "CRC corrompu rejete (EBADMSG)", NULL);
            free(out);
        }
    }
    close(sv[0]); close(sv2[0]); close(sv2[1]);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "verbose") == 0) verbose = 1;

    printf("test_protocol : protocole v%d\n", CDSM_PROTO_VERSION);
    test_sigpipe_survivant();
    test_roundtrip();
    test_header_rejete();
    test_crc_corrompu();

    printf("  ---- %d PASS / %d FAIL ----\n", pass, fail);
    return fail == 0 ? 0 : 1;
}
