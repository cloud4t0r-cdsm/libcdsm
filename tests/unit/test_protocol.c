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
/* D-13 : l'IKM du HKDF est le secret etire (PBKDF2), plus le token.   */
/* ------------------------------------------------------------------ */

static void test_derivation_d12(void) {
    /* Secret etire deterministe pour le KAT (le vecteur epingle aussi le
       sel normalise et le nombre d'iterations). */
    check(cdsm_stretch_secret("CDSMTESTTOKEN", "10.0.0.0/24", 38000, cdsm_secret) == 0,
          "stretch_secret OK", NULL);

    unsigned char nonce[CDSM_NONCE_WIRE_SIZE];
    for (int i = 0; i < CDSM_NONCE_WIRE_SIZE; i++) nonce[i] = (unsigned char) i;

    unsigned char key[32], iv[CDSM_AES_GCM_IV_SIZE];
    check(cdsm_derive_key(nonce, sizeof(nonce), key) == 0, "derive_key OK", NULL);
    check(cdsm_derive_iv(nonce, sizeof(nonce), iv) == 0, "derive_iv OK", NULL);

    /* Oracle de propriete : l'IV ne doit pas etre un prefixe de la cle.
       Echoue avec l'ancienne derivation SHA256(nonce||token). */
    check(memcmp(iv, key, CDSM_AES_GCM_IV_SIZE) != 0,
          "D-12 : IV distinct du prefixe de la cle", NULL);

    /* Vecteurs a reponse connue : PBKDF2(token, sel="...:10.0.0.0/24:38000",
       600000) puis HKDF(sel=nonce, IKM=secret, labels cdsm-key-v3/cdsm-iv-v3).
       Fige toute la chaine — KDF, sel, iterations, labels. */
    static const unsigned char want_key[32] = {
        0x02,0x1f,0xeb,0x0d,0xf5,0xbe,0xcd,0x58,0x2c,0x47,0x41,0x4f,
        0x4e,0x25,0x15,0xf4,0xb3,0x52,0x79,0xbd,0x3b,0x77,0xf9,0x89,
        0x8a,0xff,0xaa,0x87,0x25,0xbf,0x01,0x25
    };
    static const unsigned char want_iv[CDSM_AES_GCM_IV_SIZE] = {
        0xed,0x3e,0xad,0xf7,0x8d,0x28,0xba,0xe3,0x27,0xe3,0xa7,0xa2
    };
    check(memcmp(key, want_key, sizeof(want_key)) == 0, "D-12 : cle = vecteur HKDF connu", NULL);
    check(memcmp(iv, want_iv, sizeof(want_iv)) == 0, "D-12 : IV = vecteur HKDF connu", NULL);

    /* Aller-retour GCM complet avec les material derives. */
    unsigned char plain[256];
    for (size_t i = 0; i < sizeof(plain); i++) plain[i] = (unsigned char)(i * 3 + 1);
    unsigned char aad[CDSM_AAD_SIZE];
    cdsm_build_aad(aad, 0x1122334455667788ULL, (uint32_t)sizeof(plain));
    size_t cipher_len = 0, plain_len = 0;
    unsigned char *cipher = cdsm_compress_encrypt(plain, sizeof(plain), &cipher_len, key, iv, aad, sizeof(aad));
    check(cipher != NULL, "D-12 : chiffrement avec materials derives", NULL);
    if (cipher) {
        unsigned char *back = cdsm_decrypt_uncompress(cipher, cipher_len, &plain_len,
                                                      key, iv, sizeof(plain), aad, sizeof(aad));
        check(back && plain_len == sizeof(plain) && memcmp(back, plain, sizeof(plain)) == 0,
              "D-12 : dechiffrement fidele", NULL);
        free(back);

        /* R-25 : l'AAD (epoch/orig_size) authentifie le header. Une AAD
           alteree doit invalider le tag GCM. */
        unsigned char bad_aad[CDSM_AAD_SIZE];
        memcpy(bad_aad, aad, sizeof(bad_aad));
        bad_aad[0] ^= 0x01;
        unsigned char *bad = cdsm_decrypt_uncompress(cipher, cipher_len, &plain_len,
                                                     key, iv, sizeof(plain), bad_aad, sizeof(bad_aad));
        check(bad == NULL, "R-25 : AAD alteree rejetee par GCM", NULL);
        free(bad);
        free(cipher);
    }
}

/* ------------------------------------------------------------------ */
/* D-13 : etirement du token — PBKDF2 + sel normalise + heuristique.   */
/* Avant le correctif, le token brut etait verifie tel quel partout    */
/* (handshake, cle/IV, HMAC jeton, noms de logs) : un echantillon      */
/* capture = oracle de brute-force a un SHA-256 par candidat.          */
/* ------------------------------------------------------------------ */
static void test_derivation_d13(void) {
    /* KAT du secret etire : epingle PBKDF2-HMAC-SHA256, 600000 iterations,
       sel "cdsm-kdf-salt:v1:10.0.0.0/24:38000". */
    unsigned char sec[CDSM_SECRET_SIZE];
    check(cdsm_stretch_secret("CDSMTESTTOKEN", "10.0.0.0/24", 38000, sec) == 0,
          "D-13 : stretch_secret OK", NULL);
    static const unsigned char want_sec[CDSM_SECRET_SIZE] = {
        0x6e,0x85,0x03,0x02,0x63,0x2d,0x69,0x29,0xfa,0x6c,0xb7,0x98,
        0x8f,0xe7,0x1e,0x3f,0x4f,0xaf,0xf0,0x89,0xaa,0xd4,0x76,0x9d,
        0x80,0x32,0x40,0x5c,0x8c,0x92,0x88,0x47
    };
    check(memcmp(sec, want_sec, sizeof(want_sec)) == 0, "D-13 : secret = vecteur PBKDF2 connu", NULL);

    /* Robustesse du sel : l'ecriture du CIDR ne doit pas changer le sel
       (bits hote masques) — sinon deux noeuds bien configures ne se
       verraient pas. */
    unsigned char sec2[CDSM_SECRET_SIZE];
    check(cdsm_stretch_secret("CDSMTESTTOKEN", "10.0.0.1/24", 38000, sec2) == 0 &&
          memcmp(sec, sec2, sizeof(sec)) == 0,
          "D-13 : CIDR 10.0.0.1/24 == 10.0.0.0/24 (bits hote masques)", NULL);

    /* ... mais un vrai changement de cluster (reseau ou port) change le sel. */
    check(cdsm_stretch_secret("CDSMTESTTOKEN", "10.0.1.0/24", 38000, sec2) == 0 &&
          memcmp(sec, sec2, sizeof(sec)) != 0,
          "D-13 : reseau different -> secret different", NULL);
    check(cdsm_stretch_secret("CDSMTESTTOKEN", "10.0.0.0/24", 38001, sec2) == 0 &&
          memcmp(sec, sec2, sizeof(sec)) != 0,
          "D-13 : port different -> secret different", NULL);
    check(cdsm_stretch_secret("CDSMTESTTOKEN2", "10.0.0.0/24", 38000, sec2) == 0 &&
          memcmp(sec, sec2, sizeof(sec)) != 0,
          "D-13 : token different -> secret different", NULL);

    /* CIDR invalide = echec franc (pas de sel silencieusement different). */
    check(cdsm_stretch_secret("CDSMTESTTOKEN", "pas-un-cidr", 38000, sec2) == -1,
          "D-13 : CIDR invalide refuse", NULL);

    /* D-13/E : heuristique d'entropie. */
    check(cdsm_token_is_weak("CDSMTOKEN42") == 1, "D-13/E : 'CDSMTOKEN42' juge faible", NULL);
    check(cdsm_token_is_weak("azerty") == 1, "D-13/E : 'azerty' juge faible", NULL);
    check(cdsm_token_is_weak("correct horse battery staple") == 0,
          "D-13/E : phrase longue jugee correcte", NULL);
    check(cdsm_token_is_weak("a3F9xQ7Lm2Zr8Wq1Ty5Bu0Cv6Dn4Ek9Js") == 0,
          "D-13/E : token aleatoire juge correct", NULL);
}

/* ------------------------------------------------------------------ */
/* Borne de trame : couvrir ce qu'un pair légitime peut émettre.        */
/* L'ancien plafond de 64 Mio était inférieur au pire cas d'une SHM de  */
/* CDSM_MAX_PLAIN_SIZE, donc une grosse SHM incompressible se faisait   */
/* rejeter à la réception après avoir été envoyée sans erreur.          */
/* ------------------------------------------------------------------ */
static void test_frame_bound(void) {
    check(CDSM_MAX_FRAME_SIZE > (uint64_t)(64ULL * 1024 * 1024),
          "borne trame : couvre plus que l'ancien plafond de 64 Mio", NULL);
    check(CDSM_MAX_FRAME_SIZE >= CDSM_ZLIB_BOUND(CDSM_MAX_PLAIN_SIZE) +
                                 CDSM_AES_TAG_SIZE + CDSM_CRYPTO_HEADER_SIZE,
          "borne trame : >= pire cas zlib + tag GCM + header crypto", NULL);

    /* Borne explicite testable sans allouer 256 Mio. Le corps est réellement
       présent sur le socket : si le contrôle de borne disparaît, l'appel
       réussit et l'assertion tombe. L'ancien test (payload_len=0xFFFFFFFF)
       ne distinguait pas « borne refusée » de « lecture EOF ». */
    unsigned char payload[128];
    for (size_t i = 0; i < sizeof(payload); i++) payload[i] = (unsigned char)(i ^ 0x5A);

    {
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
            fail++; printf("  FAIL socketpair borne: %s\n", strerror(errno)); return;
        }
        if (cdsm_send_block(sv[0], payload, sizeof(payload)) != 0) {
            fail++; printf("  FAIL send borne: %s\n", strerror(errno));
            close(sv[0]); close(sv[1]); return;
        }
        void *out = NULL;
        errno = 0;
        ssize_t r = cdsm_recv_block_max(sv[1], &out, 64);
        check(r == -1 && errno == EINVAL,
              "borne trame : payload 128 > max_len 64 rejete (EINVAL)", NULL);
        free(out);
        close(sv[0]); close(sv[1]);
    }
    {
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
            fail++; printf("  FAIL socketpair borne 2: %s\n", strerror(errno)); return;
        }
        if (cdsm_send_block(sv[0], payload, sizeof(payload)) != 0) {
            fail++; printf("  FAIL send borne 2: %s\n", strerror(errno));
            close(sv[0]); close(sv[1]); return;
        }
        void *out = NULL;
        ssize_t r = cdsm_recv_block_max(sv[1], &out, sizeof(payload));
        check(r == (ssize_t)sizeof(payload) && out &&
              memcmp(out, payload, sizeof(payload)) == 0,
              "borne trame : payload 128 accepte avec max_len 128", NULL);
        free(out);
        close(sv[0]); close(sv[1]);
    }

    /* Contre-preuve sur l'entrée de production cdsm_recv_block() (pas la
       variante à borne explicite). On annonce 65 Mio — au-dessus de l'ancien
       plafond de 64 Mio — puis on ferme sans envoyer le corps.
       - ancien code : rejet immédiat par la borne, errno = EINVAL ;
       - code corrigé : la borne passe, malloc réussit, recv voit EOF et rend
         -1 avec ECONNRESET (depuis R-5 : EOF renseigne errno).
       Coût : une allocation transitoire de 65 Mio, pas d'écriture réseau. */
    {
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
            fail++; printf("  FAIL socketpair borne prod: %s\n", strerror(errno)); return;
        }
        cdsm_msg_header_t h;
        h.magic = htonl(CDSM_PROTO_MAGIC);
        h.version = htons((uint16_t)CDSM_PROTO_VERSION);
        h.type = htons((uint16_t)CDSM_MSG_SHM_BLOCK);
        h.payload_len = htonl(65u * 1024u * 1024u);
        h.crc32 = 0;
        ssize_t w = send(sv[0], &h, sizeof(h), MSG_NOSIGNAL);
        close(sv[0]);   /* EOF : le corps ne viendra jamais */
        void *out = NULL;
        errno = 0;
        ssize_t r = cdsm_recv_block(sv[1], &out);
        check(w == (ssize_t)sizeof(h) && r == -1 && errno == ECONNRESET,
              "borne trame : cdsm_recv_block accepte la borne 65 Mio (ancien plafond 64 Mio)",
              errno == EINVAL ? "rejete par l'ancien plafond de 64 Mio" : NULL);
        free(out);
        close(sv[1]);
    }
}

/* ------------------------------------------------------------------ */
/* R-11/R-13 : encodage LE du header et parsing CIDR strict.           */
/* ------------------------------------------------------------------ */
static void test_wire_le_et_cidr(void) {
    unsigned char b8[8];
    cdsm_put_le64(b8, 0x0102030405060708ULL);
    static const unsigned char want8[8] = {
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01
    };
    check(memcmp(b8, want8, sizeof(want8)) == 0,
          "R-11 : put_le64 ecrit little-endian", NULL);
    check(cdsm_get_le64(b8) == 0x0102030405060708ULL,
          "R-11 : get_le64 relit la valeur", NULL);

    unsigned char b4[4];
    cdsm_put_le32(b4, 0xA1B2C3D4u);
    static const unsigned char want4[4] = { 0xD4, 0xC3, 0xB2, 0xA1 };
    check(memcmp(b4, want4, sizeof(want4)) == 0,
          "R-11 : put_le32 ecrit little-endian", NULL);
    check(cdsm_get_le32(b4) == 0xA1B2C3D4u,
          "R-11 : get_le32 relit la valeur", NULL);

    int p = -1;
    check(cdsm_parse_prefix("24", &p) == 0 && p == 24,
          "R-13 : prefixe 24 accepte", NULL);
    check(cdsm_parse_prefix("24abc", &p) == -1,
          "R-13 : prefixe '24abc' refuse", NULL);
    check(cdsm_parse_prefix("", &p) == -1,
          "R-13 : prefixe vide refuse", NULL);
    check(cdsm_parse_prefix("+24", &p) == -1,
          "R-13 : prefixe '+24' refuse", NULL);
    check(cdsm_parse_prefix("33", &p) == -1,
          "R-13 : prefixe 33 refuse", NULL);

    char out[64];
    check(cdsm_normalize_cidr("10.0.0.1/24", out, sizeof(out)) == 0 &&
          strcmp(out, "10.0.0.0/24") == 0,
          "R-13 : CIDR normalise (bits hote masques)", NULL);
    check(cdsm_normalize_cidr("10.0.0.0/24abc", out, sizeof(out)) == -1,
          "R-13 : CIDR '10.0.0.0/24abc' refuse", NULL);
    check(cdsm_normalize_cidr("10.0.0.0/", out, sizeof(out)) == -1,
          "R-13 : CIDR sans prefixe refuse", NULL);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "verbose") == 0) verbose = 1;

    printf("test_protocol : protocole v%d\n", CDSM_PROTO_VERSION);
    test_sigpipe_survivant();
    test_roundtrip();
    test_header_rejete();
    test_crc_corrompu();
    test_frame_bound();
    test_wire_le_et_cidr();
    test_derivation_d12();
    test_derivation_d13();

    printf("  ---- %d PASS / %d FAIL ----\n", pass, fail);
    return fail == 0 ? 0 : 1;
}
