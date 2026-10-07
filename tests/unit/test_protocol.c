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
#include "cdsm_crypto.h"
#include "cdsm_common.h"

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

/* ------------------------------------------------------------------ */
/* D-12 : derivation cle/IV — HKDF deux labels. Avant le correctif     */
/* l'IV etait LITTERALEMENT les 12 premiers octets de la cle.          */
/* ------------------------------------------------------------------ */
extern const char *token;   /* globale de libcdsm.c, lue par cdsm_crypto.c */

static void test_derivation_d12(void) {
    const char *saved = token;
    token = "CDSMTESTTOKEN";

    unsigned char nonce[CDSM_NONCE_WIRE_SIZE];
    for (int i = 0; i < CDSM_NONCE_WIRE_SIZE; i++) nonce[i] = (unsigned char) i;

    unsigned char key[32], iv[CDSM_AES_GCM_IV_SIZE];
    check(cdsm_derive_key(nonce, sizeof(nonce), key) == 0, "derive_key OK", NULL);
    check(cdsm_derive_iv(nonce, sizeof(nonce), iv) == 0, "derive_iv OK", NULL);

    /* Oracle de propriete : l'IV ne doit pas etre un prefixe de la cle.
       Echoue avec l'ancienne derivation SHA256(nonce||token). */
    check(memcmp(iv, key, CDSM_AES_GCM_IV_SIZE) != 0,
          "D-12 : IV distinct du prefixe de la cle", NULL);

    /* Vecteur a reponse connue (HKDF-SHA256, sel=nonce, IKM=token, labels
       cdsm-key-v3 / cdsm-iv-v3) — fige le KDF exact, toute derive qui
       bougerait silencieusement casse le cluster. */
    static const unsigned char want_key[32] = {
        0x27,0x3f,0xbf,0x2d,0xde,0xd2,0xc8,0xb5,0x6b,0x7a,0xb7,0x3a,
        0xbb,0xaf,0xdf,0x39,0xfd,0x41,0x57,0x45,0xba,0x82,0x39,0x46,
        0x24,0x01,0x6d,0xbd,0x44,0x2d,0x50,0x2d
    };
    static const unsigned char want_iv[CDSM_AES_GCM_IV_SIZE] = {
        0xd0,0x81,0x06,0xda,0xd0,0xb5,0xc3,0x5d,0xe9,0xce,0x00,0x13
    };
    check(memcmp(key, want_key, sizeof(want_key)) == 0, "D-12 : cle = vecteur HKDF connu", NULL);
    check(memcmp(iv, want_iv, sizeof(want_iv)) == 0, "D-12 : IV = vecteur HKDF connu", NULL);

    /* Aller-retour GCM complet avec les material derives. */
    unsigned char plain[256];
    for (size_t i = 0; i < sizeof(plain); i++) plain[i] = (unsigned char)(i * 3 + 1);
    size_t cipher_len = 0, plain_len = 0;
    unsigned char *cipher = cdsm_compress_encrypt(plain, sizeof(plain), &cipher_len, key, iv);
    check(cipher != NULL, "D-12 : chiffrement avec materials derives", NULL);
    if (cipher) {
        unsigned char *back = cdsm_decrypt_uncompress(cipher, cipher_len, &plain_len,
                                                      key, iv, sizeof(plain));
        check(back && plain_len == sizeof(plain) && memcmp(back, plain, sizeof(plain)) == 0,
              "D-12 : dechiffrement fidele", NULL);
        free(back);
        free(cipher);
    }
    token = saved;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "verbose") == 0) verbose = 1;

    printf("test_protocol : protocole v%d\n", CDSM_PROTO_VERSION);
    test_sigpipe_survivant();
    test_roundtrip();
    test_header_rejete();
    test_crc_corrompu();
    test_derivation_d12();

    printf("  ---- %d PASS / %d FAIL ----\n", pass, fail);
    return fail == 0 ? 0 : 1;
}
