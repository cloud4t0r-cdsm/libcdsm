#include "cdsm_crypto.h"
#include "cdsm_common.h"
#include "cdsm_proto.h"
#include <string.h>
#include <stdio.h>
#include <ctype.h>
#include <errno.h>
#include <arpa/inet.h>
#include <openssl/sha.h>
#include <openssl/crypto.h>
#include <openssl/opensslv.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>

extern unsigned char cdsm_secret[CDSM_SECRET_SIZE];

int cdsm_generate_nonce(unsigned char nonce[CDSM_NONCE_WIRE_SIZE]) {
    if (!nonce) return -1;
    return (RAND_bytes(nonce, CDSM_NONCE_WIRE_SIZE) == 1) ? 0 : -1;
}

int cdsm_generate_random_u64(uint64_t *out) {
    if (!out) return -1;
    unsigned char buf[8];
    if (RAND_bytes(buf, sizeof(buf)) != 1) return -1;
    /* On évite 0 (valeur réservée) en forçant le bit de poids fort si nécessaire */
    uint64_t val = 0;
    for (int i = 0; i < 8; i++) {
        val = (val << 8) | buf[i];
    }
    if (val == 0) val = 1; /* garantie non-nul */
    *out = val;
    return 0;
}

/* ================================================================
 * D-13 : étirement du token (Argon2id depuis v7, PBKDF2 en v4-v6) et sel
 * normalisé.
 *
 * Le token humain ne sert plus jamais directement comme matériau de
 * vérification : tout ce qui prouve ou dérive le token passe par le
 * secret étiré (32 o aléatoires en apparence). Un échantillon capturé
 * (handshake, frame, HMAC jeton, nom de log) ne se vérifie plus en un
 * SHA-256 par candidat : il faut refaire l'étirement Argon2id par candidat.
 * ================================================================ */

/* R-13 : parse un préfixe CIDR de façon stricte. `atoi` acceptait
   "24abc" comme 24 et "" comme 0, alors que le README promet un refus des
   CIDR invalides. Retourne 0 si le préfixe est un entier décimal nu dans
   [0,32], -1 sinon. */
int cdsm_parse_prefix(const char *s, int *out) {
    if (!s || !*s || !out) return -1;
    if (!isdigit((unsigned char)s[0])) return -1;   /* rejette +, -, espaces */
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (end == s || *end != '\0' || errno == ERANGE || v < 0 || v > 32) return -1;
    *out = (int)v;
    return 0;
}

int cdsm_normalize_cidr(const char *net_cidr, char out[], size_t outlen) {
    if (!net_cidr || !out || outlen < 9) return -1;
    char copie[64];
    snprintf(copie, sizeof(copie), "%s", net_cidr);
    char *barre = strchr(copie, '/');
    if (!barre) return -1;
    *barre = '\0';
    int prefix = 0;
    if (cdsm_parse_prefix(barre + 1, &prefix) != 0) return -1;
    struct in_addr a;
    if (inet_pton(AF_INET, copie, &a) != 1) return -1;
    uint32_t ip = ntohl(a.s_addr);
    uint32_t mask = prefix ? (0xFFFFFFFFu << (32 - prefix)) : 0;
    a.s_addr = htonl(ip & mask);
    char reseau[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &a, reseau, sizeof(reseau))) return -1;
    snprintf(out, outlen, "%s/%d", reseau, prefix);
    return 0;
}

int cdsm_stretch_secret(const char *tok, const char *net_cidr, int port,
                        unsigned char out[CDSM_SECRET_SIZE]) {
    if (!tok || tok[0] == '\0' || !net_cidr) return -1;
    char cidr_norm[64];
    if (cdsm_normalize_cidr(net_cidr, cidr_norm, sizeof(cidr_norm)) != 0) return -1;
    /* Sel public, déterministe, propre au cluster : le préfixe (v2 depuis
       le passage à Argon2id) assure la séparation de domaine si le schéma
       évolue. */
    char salt[128];
    int salt_len = snprintf(salt, sizeof(salt), "cdsm-kdf-salt:v2:%s:%d", cidr_norm, port);
    if (salt_len <= 0 || (size_t)salt_len >= sizeof(salt)) return -1;

    /* Proto v7 : Argon2id via le provider par défaut d'OpenSSL (>= 3.2).
       m = 64 MiB, t = 3, p = 1, threads = 1. Paramètres passés par
       OSSL_PARAM — pas de dépendance externe, libcrypto seulement. */
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
    if (!kdf) return -1;
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!kctx) return -1;

    unsigned int iter = CDSM_ARGON2_ITER;
    unsigned int lanes = CDSM_ARGON2_LANES;
    unsigned int threads = 1;
    uint64_t mem_kib = CDSM_ARGON2_MEM_KIB;
    OSSL_PARAM params[8];
    int i = 0;
    params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD,
                                                    (void *)tok, strlen(tok));
    params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                                                    salt, (size_t)salt_len);
    params[i++] = OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &iter);
    params[i++] = OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ARGON2_LANES, &lanes);
    params[i++] = OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_THREADS, &threads);
    params[i++] = OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_ARGON2_MEMCOST, &mem_kib);
    params[i++] = OSSL_PARAM_construct_end();

    int ok = EVP_KDF_derive(kctx, out, CDSM_SECRET_SIZE, params) == 1;
    EVP_KDF_CTX_free(kctx);
    if (!ok) { OPENSSL_cleanse(out, CDSM_SECRET_SIZE); return -1; }
    return 0;
}

/* R-12 : empreinte hexadécimale du secret étiré, utilisée pour nommer le
   segment SHM. Le token n'apparaît plus dans /dev/shm (lisible par tout
   utilisateur local via `ls`), et l'empreinte n'est pas un oracle rapide :
   la retrouver depuis un candidat coûte l'étirement Argon2id complet. */
int cdsm_secret_fingerprint(char out[65]) {
    /* Proto v6 : sous-clé K_name, label "shm". Stable entre redémarrages. */
    return cdsm_name_fingerprint("shm", out);
}

int cdsm_token_is_weak(const char *tok) {
    if (!tok || tok[0] == '\0') return 1;
    size_t len = strlen(tok);
    int lower = 0, upper = 0, digit = 0, other = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)tok[i];
        if (islower(c)) lower = 1;
        else if (isupper(c)) upper = 1;
        else if (isdigit(c)) digit = 1;
        else other = 1;
    }
    int classes = lower + upper + digit + other;
    /* Court = faible ; long mais monotone (un seul type) = faible aussi. */
    return (len < 16 || (len < 24 && classes < 3)) ? 1 : 0;
}

/* D-12 : dérivation HKDF-SHA256 (RFC 5869), bloc d'Expand unique (sorties
   <= 32 octets). L'ancienne derivation etait key = SHA256(nonce||token) et
   iv = key[0..12] : l'IV etait LITTERALEMENT un prefixe de la cle. Ici le
   Extract melange le nonce (sel) et le secret etire (IKM), et deux labels
   distincts produisent une cle et un IV cryptographiquement independants.
   Rupture de compat fil assumee : CDSM_PROTO_VERSION passe a 3, un cluster
   mixé se rejette au handshake avec log explicite (montee coordonnee,
   meme mecanisme qu'en v2). D-13 : l'IKM n'est plus le token brut mais le
   secret etire — proto v4. */
/* HKDF-SHA256 (RFC 5869), bloc d'Expand unique (sorties <= 32 octets).
   `salt` = sel de l'Extract, `ikm` = matériau d'entrée, `info` = label
   d'Expand. Version binaire de l'info (les labels v6 y ajoutent les iid). */
static int cdsm_hkdf_info(const unsigned char *salt, size_t salt_len,
                          const unsigned char *ikm, size_t ikm_len,
                          const unsigned char *info, size_t info_len,
                          unsigned char *out, size_t out_len) {
    unsigned char prk[32], t1[32];
    unsigned int l = 0;
    if (!salt || !ikm || !info || !out || salt_len == 0 || ikm_len == 0 || out_len > 32)
        return -1;
    /* Extract : PRK = HMAC-SHA256(key=salt, msg=ikm) */
    if (HMAC(EVP_sha256(), salt, (int) salt_len,
             ikm, (int) ikm_len, prk, &l) == NULL || l != 32) {
        OPENSSL_cleanse(prk, sizeof(prk));
        return -1;
    }
    /* Expand (1 bloc) : T(1) = HMAC-SHA256(PRK, info || 0x01) */
    unsigned char block[80];
    if (info_len + 1 > sizeof(block)) {
        OPENSSL_cleanse(prk, sizeof(prk));
        return -1;
    }
    memcpy(block, info, info_len);
    block[info_len] = 0x01;
    l = 0;
    if (HMAC(EVP_sha256(), prk, 32, block, info_len + 1, t1, &l) == NULL || l != 32) {
        OPENSSL_cleanse(prk, sizeof(prk));
        return -1;
    }
    memcpy(out, t1, out_len);
    /* HS-4 : OPENSSL_cleanse et non memset, que le compilateur peut
       eliminer comme ecriture morte sur des buffers locaux. */
    OPENSSL_cleanse(prk, sizeof(prk));
    OPENSSL_cleanse(t1, sizeof(t1));
    OPENSSL_cleanse(block, sizeof(block));
    return 0;
}

int cdsm_hash_nonce_secret(const unsigned char *nonce, size_t nonce_len,
                           const unsigned char *secret, size_t secret_len, unsigned char out[32]) {
    if (!nonce || !secret || !out || nonce_len == 0 || secret_len == 0) return -1;
#if defined(OPENSSL_VERSION_MAJOR) && OPENSSL_VERSION_MAJOR >= 3
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (!mdctx) return -1;
    int ok = 0;
    if (EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL) == 1 &&
        EVP_DigestUpdate(mdctx, nonce, nonce_len) == 1 &&
        EVP_DigestUpdate(mdctx, secret, secret_len) == 1) {
        unsigned int outlen = 0;
        if (EVP_DigestFinal_ex(mdctx, out, &outlen) == 1 && outlen == 32) ok = 1;
    }
    EVP_MD_CTX_free(mdctx);
    return ok ? 0 : -1;
#else
    SHA256_CTX ctx; SHA256_Init(&ctx);
    SHA256_Update(&ctx, nonce, nonce_len);
    SHA256_Update(&ctx, secret, secret_len);
    SHA256_Final(out, &ctx);
    return 0;
#endif
}

int cdsm_hmac_tag(const unsigned char *msg, size_t msg_len,
                  const unsigned char *key, size_t key_len, unsigned char out_tag[CDSM_TOKEN_TAG_SIZE]) {
    if (!msg || !key || key_len == 0 || !out_tag) return -1;
    unsigned int outlen = 0;
    unsigned char full[EVP_MAX_MD_SIZE];
    if (HMAC(EVP_sha256(), key, (int) key_len, msg, msg_len, full, &outlen) == NULL) return -1;
    memcpy(out_tag, full, outlen < CDSM_TOKEN_TAG_SIZE ? outlen : CDSM_TOKEN_TAG_SIZE);
    OPENSSL_cleanse(full, sizeof(full));
    return (outlen >= CDSM_TOKEN_TAG_SIZE) ? 0 : -1;
}

/* ================================================================
 * Proto v6 (D-13) — arbre de clés, tags handshake et X25519
 * ================================================================ */

/* HMAC-SHA256 complet (32 octets) ; utilisé par l'arbre et les tags. */
static int cdsm_hmac_sha256(const unsigned char *key, size_t key_len,
                            const unsigned char *msg, size_t msg_len,
                            unsigned char out[32]) {
    unsigned int l = 0;
    if (!key || !msg || !out || key_len == 0) return -1;
    if (HMAC(EVP_sha256(), key, (int) key_len, msg, msg_len, out, &l) == NULL || l != 32)
        return -1;
    return 0;
}

int cdsm_derive_subkeys(const unsigned char *secret, size_t secret_len, cdsm_keys_t *out) {
    static const unsigned char salt[7] = { 'c','d','s','m','-','v','6' };
    static const char info_hs[]    = "handshake";
    static const char info_token[] = "token-mac";
    static const char info_name[]  = "names";
    if (!secret || !out || secret_len == 0) return -1;
    if (cdsm_hkdf_info(salt, sizeof(salt), secret, secret_len,
                       (const unsigned char *)info_hs, sizeof(info_hs) - 1,
                       out->hs, sizeof(out->hs)) != 0 ||
        cdsm_hkdf_info(salt, sizeof(salt), secret, secret_len,
                       (const unsigned char *)info_token, sizeof(info_token) - 1,
                       out->token, sizeof(out->token)) != 0 ||
        cdsm_hkdf_info(salt, sizeof(salt), secret, secret_len,
                       (const unsigned char *)info_name, sizeof(info_name) - 1,
                       out->name, sizeof(out->name)) != 0) {
        OPENSSL_cleanse(out, sizeof(*out));
        return -1;
    }
    return 0;
}

int cdsm_name_fingerprint(const char *label, char out[65]) {
    unsigned char mac[32];
    if (!label || !out) return -1;
    if (cdsm_hmac_sha256(cdsm_keys.name, sizeof(cdsm_keys.name),
                         (const unsigned char *)label, strlen(label), mac) != 0)
        return -1;
    for (int i = 0; i < 32; i++) snprintf(out + i * 2, 3, "%02x", mac[i]);
    OPENSSL_cleanse(mac, sizeof(mac));
    return 0;
}

/* --- X25519 ------------------------------------------------------ */

int cdsm_x25519_keypair(unsigned char priv[32], unsigned char pub[32]) {
    if (!priv || !pub) return -1;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    if (!ctx) return -1;
    EVP_PKEY *pkey = NULL;
    size_t priv_len = 32, pub_len = 32;
    int ok = 0;
    if (EVP_PKEY_keygen_init(ctx) == 1 &&
        EVP_PKEY_keygen(ctx, &pkey) == 1 &&
        EVP_PKEY_get_raw_private_key(pkey, priv, &priv_len) == 1 && priv_len == 32 &&
        EVP_PKEY_get_raw_public_key(pkey, pub, &pub_len) == 1 && pub_len == 32)
        ok = 1;
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    if (!ok) {
        OPENSSL_cleanse(priv, 32);
        OPENSSL_cleanse(pub, 32);
        return -1;
    }
    return 0;
}

int cdsm_x25519_shared(const unsigned char priv[32], const unsigned char peer_pub[32],
                       unsigned char out[32]) {
    if (!priv || !peer_pub || !out) return -1;
    EVP_PKEY *sk = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32);
    EVP_PKEY *pk = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_pub, 32);
    EVP_PKEY_CTX *ctx = sk ? EVP_PKEY_CTX_new(sk, NULL) : NULL;
    size_t len = 32;
    int ok = 0;
    if (ctx && pk &&
        EVP_PKEY_derive_init(ctx) == 1 &&
        EVP_PKEY_derive_set_peer(ctx, pk) == 1 &&
        EVP_PKEY_derive(ctx, out, &len) == 1 && len == 32) {
        /* Rejette le point d'ordre faible (secret partagé tout-à-zéro). */
        unsigned char acc = 0;
        for (int i = 0; i < 32; i++) acc |= out[i];
        ok = (acc != 0);
    }
    if (!ok) OPENSSL_cleanse(out, 32);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pk);
    EVP_PKEY_free(sk);
    return ok ? 0 : -1;
}

int cdsm_derive_session(const unsigned char *ss, size_t ss_len,
                        const unsigned char *salt, size_t salt_len,
                        const unsigned char *iid_c, const unsigned char *iid_s,
                        unsigned char out[32]) {
    static const char label[] = "cdsm-session-v6";
    unsigned char info[sizeof(label) - 1 + 2 * 16];
    size_t n = 0;
    if (!ss || !salt || !iid_c || !iid_s || !out || ss_len == 0 || salt_len == 0)
        return -1;
    memcpy(info, label, sizeof(label) - 1); n = sizeof(label) - 1;
    memcpy(info + n, iid_c, 16); n += 16;
    memcpy(info + n, iid_s, 16); n += 16;
    return cdsm_hkdf_info(salt, salt_len, ss, ss_len, info, n, out, 32);
}

/* Construit et signe le transcript du handshake v6.
   tag_c absent => tag client ; tag_c/eph_s/iid_s présents => tag serveur. */
static int cdsm_hs_tag(const char *label,
                       const unsigned char eph_c[32], const unsigned char nonce_c[16],
                       const unsigned char iid_c[16],
                       const unsigned char *tag_c, const unsigned char *eph_s,
                       const unsigned char *iid_s, unsigned char out[32]) {
    unsigned char msg[160];
    size_t len = strlen(label);
    if (len + 4 + 32 + 16 + 16 + 32 + 32 + 16 > sizeof(msg)) return -1;
    memcpy(msg, label, len);
    cdsm_put_le32(msg + len, (uint32_t)CDSM_PROTO_VERSION); len += 4;
    memcpy(msg + len, eph_c, 32); len += 32;
    memcpy(msg + len, nonce_c, 16); len += 16;
    memcpy(msg + len, iid_c, 16); len += 16;
    if (tag_c) { memcpy(msg + len, tag_c, 32); len += 32; }
    if (eph_s) { memcpy(msg + len, eph_s, 32); len += 32; }
    if (iid_s) { memcpy(msg + len, iid_s, 16); len += 16; }
    int rc = cdsm_hmac_sha256(cdsm_keys.hs, sizeof(cdsm_keys.hs), msg, len, out);
    OPENSSL_cleanse(msg, sizeof(msg));
    return rc;
}

int cdsm_hs_client_tag(const unsigned char eph_c[32], const unsigned char nonce_c[16],
                       const unsigned char iid_c[16], unsigned char out[32]) {
    return cdsm_hs_tag("cdsm-hs-c6", eph_c, nonce_c, iid_c, NULL, NULL, NULL, out);
}

int cdsm_hs_server_tag(const unsigned char eph_c[32], const unsigned char nonce_c[16],
                       const unsigned char iid_c[16], const unsigned char tag_c[32],
                       const unsigned char eph_s[32], const unsigned char iid_s[16],
                       unsigned char out[32]) {
    return cdsm_hs_tag("cdsm-hs-s6", eph_c, nonce_c, iid_c, tag_c, eph_s, iid_s, out);
}

int cdsm_derive_frame_key(const unsigned char session[32],
                          const unsigned char *nonce, size_t nonce_len,
                          unsigned char key[32]) {
    static const char info[] = "cdsm-frame-key-v6";
    if (!session || !nonce || !key || nonce_len == 0) return -1;
    return cdsm_hkdf_info(nonce, nonce_len, session, 32,
                          (const unsigned char *)info, sizeof(info) - 1, key, 32);
}

int cdsm_derive_frame_iv(const unsigned char session[32],
                         const unsigned char *nonce, size_t nonce_len,
                         unsigned char iv[CDSM_AES_GCM_IV_SIZE]) {
    static const char info[] = "cdsm-frame-iv-v6";
    if (!session || !nonce || !iv || nonce_len == 0) return -1;
    return cdsm_hkdf_info(nonce, nonce_len, session, 32,
                          (const unsigned char *)info, sizeof(info) - 1,
                          iv, CDSM_AES_GCM_IV_SIZE);
}
