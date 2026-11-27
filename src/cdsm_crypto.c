#include "cdsm_crypto.h"
#include "cdsm_common.h"
#include <string.h>
#include <stdio.h>
#include <ctype.h>
#include <errno.h>
#include <arpa/inet.h>
#include <openssl/sha.h>
#include <openssl/opensslv.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>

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
 * D-13 : étirement du token (PBKDF2) et sel normalisé.
 *
 * Le token humain ne sert plus jamais directement comme matériau de
 * vérification : tout ce qui prouve ou dérive le token passe par le
 * secret étiré (32 o aléatoires en apparence). Un échantillon capturé
 * (handshake, frame, HMAC jeton, nom de log) ne se vérifie plus en un
 * SHA-256 par candidat : il faut refaire le PBKDF2 par candidat.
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
    /* Sel public, déterministe, propre au cluster : le préfixe assure la
       séparation de domaine si le schéma évolue. */
    char salt[128];
    int salt_len = snprintf(salt, sizeof(salt), "cdsm-kdf-salt:v1:%s:%d", cidr_norm, port);
    if (salt_len <= 0 || (size_t)salt_len >= sizeof(salt)) return -1;
    if (PKCS5_PBKDF2_HMAC(tok, (int)strlen(tok),
                          (const unsigned char *)salt, salt_len,
                          CDSM_KDF_ITERATIONS, EVP_sha256(),
                          CDSM_SECRET_SIZE, out) != 1)
        return -1;
    return 0;
}

/* R-12 : empreinte hexadécimale du secret étiré, utilisée pour nommer le
   segment SHM. Le token n'apparaît plus dans /dev/shm (lisible par tout
   utilisateur local via `ls`), et l'empreinte n'est pas un oracle rapide :
   la retrouver depuis un candidat coûte le PBKDF2 complet. */
int cdsm_secret_fingerprint(char out[65]) {
    if (!out) return -1;
    static const unsigned char nonce[8] = {'c','d','s','m','-','s','h','m'};
    unsigned char h[32];
    if (cdsm_hash_nonce_secret(nonce, sizeof(nonce), cdsm_secret, CDSM_SECRET_SIZE, h) != 0)
        return -1;
    for (int i = 0; i < 32; i++) snprintf(out + i * 2, 3, "%02x", h[i]);
    memset(h, 0, sizeof(h));
    return 0;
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
static int cdsm_hkdf_label(const unsigned char *nonce, size_t nonce_len,
                           const unsigned char *sec, size_t sec_len, const char *label,
                           unsigned char *out, size_t out_len) {
    unsigned char prk[32], t1[32];
    unsigned int l = 0;
    if (!nonce || !sec || !label || !out || nonce_len == 0 || sec_len == 0 || out_len > 32)
        return -1;
    /* Extract : PRK = HMAC-SHA256(key=nonce, msg=secret) */
    if (HMAC(EVP_sha256(), nonce, (int) nonce_len,
             sec, (int) sec_len, prk, &l) == NULL || l != 32)
        return -1;
    /* Expand (1 bloc) : T(1) = HMAC-SHA256(PRK, label || 0x01) */
    unsigned char block[64];
    size_t llen = strlen(label);
    if (llen + 1 > sizeof(block)) { memset(prk, 0, sizeof(prk)); return -1; }
    memcpy(block, label, llen);
    block[llen] = 0x01;
    l = 0;
    if (HMAC(EVP_sha256(), prk, 32, block, llen + 1, t1, &l) == NULL || l != 32) {
        memset(prk, 0, sizeof(prk));
        return -1;
    }
    memcpy(out, t1, out_len);
    memset(prk, 0, sizeof(prk));
    memset(t1, 0, sizeof(t1));
    memset(block, 0, sizeof(block));
    return 0;
}

int cdsm_derive_key(const unsigned char *nonce, size_t nonce_len, unsigned char key[32]) {
    if (!nonce || !key) return -1;
    return cdsm_hkdf_label(nonce, nonce_len, cdsm_secret, CDSM_SECRET_SIZE, "cdsm-key-v3", key, 32);
}

int cdsm_derive_iv(const unsigned char *nonce, size_t nonce_len, unsigned char iv[CDSM_AES_GCM_IV_SIZE]) {
    if (!nonce || !iv) return -1;
    return cdsm_hkdf_label(nonce, nonce_len, cdsm_secret, CDSM_SECRET_SIZE, "cdsm-iv-v3", iv, CDSM_AES_GCM_IV_SIZE);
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
    memset(full, 0, sizeof(full));
    return (outlen >= CDSM_TOKEN_TAG_SIZE) ? 0 : -1;
}
