/* test_keys — proto v6 : arbre de clés, tags handshake, X25519, sessions.
 *
 * Oracles :
 *  - KAT de l'arbre HKDF (K_hs, K_token, K_name) sur le secret étiré du
 *    vecteur D-13 — fige les labels et la séparation de domaine ;
 *  - noms de logs/segment = HMAC(K_name, "log"/"shm"), vecteurs connus ;
 *  - KAT de dérivation de session et de clé/IV de trame ;
 *  - X25519 : vecteur RFC 7748 ; les deux sens donnent le même secret ;
 *    un point d'ordre faible (tout-à-zéro) est rejeté ;
 *  - les tags client/serveur changent dès qu'un octet du transcript change
 *    (version, eph, nonce, iid, tag client).
 */
#include <stdio.h>
#include <string.h>
#include "cdsm_crypto.h"
#include "cdsm_common.h"
#include "cdsm_proto.h"

static int fails = 0;
static void check(int cond, const char *label) {
    if (!cond) { printf("FAIL %s\n", label); fails++; }
}

int main(void) {
    /* Secret étiré du vecteur D-13 (token CDSMTESTTOKEN, 10.0.0.0/24, 38000). */
    static const unsigned char secret[CDSM_SECRET_SIZE] = {
        0xc5,0x34,0xc5,0x11,0x7f,0x78,0x0b,0x5f,0xb1,0xca,0xb5,0x54,
        0x0c,0x9e,0x77,0x0b,0xaf,0xf8,0x08,0x46,0xb2,0x9e,0x86,0xef,
        0xf1,0xd4,0xef,0x2d,0x16,0x23,0x60,0xd1
    };
    static const unsigned char want_hs[32] = {
        0x36,0xab,0x61,0xfa,0x1d,0xd8,0x22,0x03,0xad,0xce,0xc8,0x6a,
        0xb4,0x0f,0x23,0xa0,0x88,0x5b,0x62,0x8c,0xdb,0x76,0xb0,0xdc,
        0xbd,0x1a,0x74,0xa4,0x2c,0x37,0xb5,0x2c
    };
    static const unsigned char want_token[32] = {
        0xd5,0xb8,0x7e,0x74,0xe2,0x90,0x57,0x6a,0xf2,0x1b,0xd2,0xcd,
        0x26,0xa8,0x0a,0x8f,0x93,0xf1,0x5f,0x56,0x83,0xe6,0xa7,0x93,
        0x76,0xeb,0x9c,0xd9,0x51,0x25,0xac,0x0b
    };
    static const unsigned char want_name[32] = {
        0x2b,0xf8,0x2f,0xcf,0xf9,0x35,0x86,0xd8,0xa2,0xea,0xe6,0x41,
        0xd4,0x08,0x2f,0xd5,0x07,0x33,0x3a,0xbc,0x3a,0xff,0xd4,0x81,
        0x80,0x57,0x36,0x51,0x5e,0x5b,0x4c,0x63
    };

    cdsm_keys_t k;
    check(cdsm_derive_subkeys(secret, sizeof(secret), &k) == 0, "derive_subkeys OK");
    check(memcmp(k.hs, want_hs, 32) == 0, "KAT K_hs");
    check(memcmp(k.token, want_token, 32) == 0, "KAT K_token");
    check(memcmp(k.name, want_name, 32) == 0, "KAT K_name");
    check(memcmp(k.hs, k.token, 32) != 0 && memcmp(k.hs, k.name, 32) != 0 &&
          memcmp(k.token, k.name, 32) != 0, "sous-cles independantes");

    /* Les noms utilisent la table globale cdsm_keys. */
    memcpy(&cdsm_keys, &k, sizeof(k));
    char fp[65];
    check(cdsm_name_fingerprint("log", fp) == 0 &&
          strcmp(fp, "296bd06314b21a55d22d641c12b7de4133968dd55e88394797b133e8f9153ca4") == 0,
          "KAT nom de log");
    check(cdsm_name_fingerprint("shm", fp) == 0 &&
          strcmp(fp, "ab3f9ef8eb4efa59ffdc491a04137d57e6d76d2f56f009d2d77c1f74c613fc90") == 0,
          "KAT nom de segment");
    check(cdsm_secret_fingerprint(fp) == 0 &&
          strcmp(fp, "ab3f9ef8eb4efa59ffdc491a04137d57e6d76d2f56f009d2d77c1f74c613fc90") == 0,
          "secret_fingerprint == nom de segment");
    check(cdsm_name_fingerprint("log", fp) == 0 &&
          strcmp(fp, "ab3f9ef8eb4efa59ffdc491a04137d57e6d76d2f56f009d2d77c1f74c613fc90") != 0,
          "log != shm (labels distincts)");

    /* KAT clé/IV de trame (session = 0x00..0x1f, nonce = 0x00..0x0f). */
    unsigned char session[32], nonce[CDSM_NONCE_WIRE_SIZE], key[32], iv[CDSM_AES_GCM_IV_SIZE];
    for (int i = 0; i < 32; i++) session[i] = (unsigned char)i;
    for (int i = 0; i < CDSM_NONCE_WIRE_SIZE; i++) nonce[i] = (unsigned char)i;
    static const unsigned char want_fk[32] = {
        0x03,0x3e,0x18,0x19,0x8d,0x1b,0x6d,0xaf,0xc0,0x19,0xd6,0xe7,
        0xfc,0xbe,0x49,0xb3,0x4f,0x0c,0xd6,0x58,0x3e,0x91,0xf3,0xc4,
        0x50,0x10,0x14,0x02,0xbb,0xaf,0x69,0xb6
    };
    static const unsigned char want_fiv[CDSM_AES_GCM_IV_SIZE] = {
        0xca,0x69,0xe0,0x3b,0x68,0x17,0x91,0x9a,0x54,0x52,0xa4,0xf5
    };
    check(cdsm_derive_frame_key(session, nonce, sizeof(nonce), key) == 0 &&
          memcmp(key, want_fk, 32) == 0, "KAT cle de trame");
    check(cdsm_derive_frame_iv(session, nonce, sizeof(nonce), iv) == 0 &&
          memcmp(iv, want_fiv, sizeof(iv)) == 0, "KAT IV de trame");
    check(memcmp(iv, key, sizeof(iv)) != 0, "IV != prefixe de la cle (D-12)");

    /* KAT de session (ss = 0x00..0x1f, iid_c = 0x11*, iid_s = 0x22*). */
    unsigned char ss[32], iid_c[16], iid_s[16], sess[32];
    for (int i = 0; i < 32; i++) ss[i] = (unsigned char)i;
    memset(iid_c, 0x11, sizeof(iid_c));
    memset(iid_s, 0x22, sizeof(iid_s));
    static const unsigned char want_sess[32] = {
        0x9e,0x0b,0x1d,0x97,0x0e,0xd8,0x73,0x21,0x28,0x05,0x5d,0x61,
        0xb1,0x94,0x03,0x46,0x84,0xd3,0xdb,0xa4,0x1e,0xd4,0x8f,0x98,
        0x86,0xe0,0x04,0x08,0xe5,0x88,0x92,0xb3
    };
    check(cdsm_derive_session(ss, sizeof(ss), nonce, sizeof(nonce), iid_c, iid_s, sess) == 0 &&
          memcmp(sess, want_sess, 32) == 0, "KAT cle de session");

    /* X25519 : vecteur RFC 7748 §6.1. */
    static const unsigned char alice_priv[32] = {
        0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,
        0x51,0xb2,0x66,0x45,0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,
        0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a
    };
    static const unsigned char bob_pub[32] = {
        0xde,0x9e,0xdb,0x7d,0x7b,0x7d,0xc1,0xb4,0xd3,0x5b,0x61,0xc2,
        0xec,0xe4,0x35,0x37,0x3f,0x83,0x43,0xc8,0x5b,0x78,0x67,0x4d,
        0xad,0xfc,0x7e,0x14,0x6f,0x88,0x2b,0x4f
    };
    static const unsigned char want_shared[32] = {
        0x4a,0x5d,0x9d,0x5b,0xa4,0xce,0x2d,0xe1,0x72,0x8e,0x3b,0xf4,
        0x80,0x35,0x0f,0x25,0xe0,0x7e,0x21,0xc9,0x47,0xd1,0x9e,0x33,
        0x76,0xf0,0x9b,0x3c,0x1e,0x16,0x17,0x42
    };
    unsigned char shared[32];
    check(cdsm_x25519_shared(alice_priv, bob_pub, shared) == 0 &&
          memcmp(shared, want_shared, 32) == 0, "KAT X25519 RFC 7748");
    unsigned char zero[32]; memset(zero, 0, sizeof(zero));
    check(cdsm_x25519_shared(alice_priv, zero, shared) != 0, "X25519 rejette le point tout-a-zero");

    unsigned char pc[32], Pc[32], ps[32], Ps[32];
    check(cdsm_x25519_keypair(pc, Pc) == 0 && cdsm_x25519_keypair(ps, Ps) == 0, "keypair OK");
    unsigned char s1[32], s2[32];
    check(cdsm_x25519_shared(pc, Ps, s1) == 0 && cdsm_x25519_shared(ps, Pc, s2) == 0 &&
          memcmp(s1, s2, 32) == 0, "DH symetrique");

    /* Tags handshake : tout octet du transcript compte. */
    unsigned char tag_c[32], tag_c2[32], tag_s[32], tag_s2[32];
    unsigned char iid_a[16], iid_b[16];
    memset(iid_a, 0x33, sizeof(iid_a));
    memset(iid_b, 0x44, sizeof(iid_b));
    check(cdsm_hs_client_tag(Pc, nonce, iid_a, tag_c) == 0, "tag client OK");
    check(cdsm_hs_client_tag(Pc, nonce, iid_b, tag_c2) == 0 &&
          memcmp(tag_c, tag_c2, 32) != 0, "tag client sensible a iid");
    unsigned char nonce2[CDSM_NONCE_WIRE_SIZE];
    memcpy(nonce2, nonce, sizeof(nonce2));
    nonce2[0] ^= 0x01;
    check(cdsm_hs_client_tag(Pc, nonce2, iid_a, tag_c2) == 0 &&
          memcmp(tag_c, tag_c2, 32) != 0, "tag client sensible au nonce");
    check(cdsm_hs_server_tag(Pc, nonce, iid_a, tag_c, Ps, iid_b, tag_s) == 0, "tag serveur OK");
    unsigned char tag_c_bad[32];
    memcpy(tag_c_bad, tag_c, sizeof(tag_c_bad));
    tag_c_bad[0] ^= 0x01;
    check(cdsm_hs_server_tag(Pc, nonce, iid_a, tag_c_bad, Ps, iid_b, tag_s2) == 0 &&
          memcmp(tag_s, tag_s2, 32) != 0, "tag serveur lie au tag client");

    if (fails) { printf("test_keys : %d FAIL\n", fails); return 1; }
    printf("test_keys : PASS\n");
    return 0;
}
