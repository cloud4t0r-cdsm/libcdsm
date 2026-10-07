#include "cdsm_crypto.h"
#include <string.h>
#include <openssl/sha.h>
#include <openssl/opensslv.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>

extern const char *token;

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

/* D-12 : derivation HKDF-SHA256 (RFC 5869), bloc d'Expand unique (sorties
   <= 32 octets). L'ancienne derivation etait key = SHA256(nonce||token) et
   iv = key[0..12] : l'IV etait LITTERALEMENT un prefixe de la cle. Ici le
   Extract melange le nonce (sel) et le token (IKM), et deux labels distincts
   produisent une cle et un IV cryptographiquement independants.
   Rupture de compat fil assumee : CDSM_PROTO_VERSION passe a 3, un cluster
   mixé se rejette au handshake avec log explicite (montee coordonnee,
   meme mecanisme qu'en v2). */
static int cdsm_hkdf_label(const unsigned char *nonce, size_t nonce_len,
                           const char *tok, const char *label,
                           unsigned char *out, size_t out_len) {
    unsigned char prk[32], t1[32];
    unsigned int l = 0;
    if (!nonce || !tok || !label || !out || nonce_len == 0 || out_len > 32)
        return -1;
    /* Extract : PRK = HMAC-SHA256(key=nonce, msg=token) */
    if (HMAC(EVP_sha256(), nonce, (int) nonce_len,
             (const unsigned char *) tok, (int) strlen(tok), prk, &l) == NULL || l != 32)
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
    const char *tok = token ? token : "cdsm-default-token";
    return cdsm_hkdf_label(nonce, nonce_len, tok, "cdsm-key-v3", key, 32);
}

int cdsm_derive_iv(const unsigned char *nonce, size_t nonce_len, unsigned char iv[CDSM_AES_GCM_IV_SIZE]) {
    if (!nonce || !iv) return -1;
    const char *tok = token ? token : "cdsm-default-token";
    return cdsm_hkdf_label(nonce, nonce_len, tok, "cdsm-iv-v3", iv, CDSM_AES_GCM_IV_SIZE);
}

int cdsm_sha256_nonce_token(const unsigned char *nonce, size_t nonce_len, const char *token, unsigned char out[32]) {
    if (!nonce || !token || !out || nonce_len == 0) return -1;
#if defined(OPENSSL_VERSION_MAJOR) && OPENSSL_VERSION_MAJOR >= 3
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (!mdctx) return -1;
    int ok = 0;
    if (EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL) == 1 &&
        EVP_DigestUpdate(mdctx, nonce, nonce_len) == 1 &&
        EVP_DigestUpdate(mdctx, token, strlen(token)) == 1) {
        unsigned int outlen = 0;
        if (EVP_DigestFinal_ex(mdctx, out, &outlen) == 1 && outlen == 32) ok = 1;
    }
    EVP_MD_CTX_free(mdctx);
    return ok ? 0 : -1;
#else
    SHA256_CTX ctx; SHA256_Init(&ctx);
    SHA256_Update(&ctx, nonce, nonce_len);
    SHA256_Update(&ctx, token, strlen(token));
    SHA256_Final(out, &ctx);
    return 0;
#endif
}

int cdsm_hmac_tag(const unsigned char *msg, size_t msg_len, const char *key, unsigned char out_tag[CDSM_TOKEN_TAG_SIZE]) {
    if (!msg || !out_tag) return -1;
    const unsigned char *k = (key && key[0]) ? (const unsigned char *) key : (const unsigned char *) "cdsm-default-token";
    unsigned int outlen = 0;
    unsigned char full[EVP_MAX_MD_SIZE];
    if (HMAC(EVP_sha256(), k, (int) strlen((const char *) k), msg, msg_len, full, &outlen) == NULL) return -1;
    memcpy(out_tag, full, outlen < CDSM_TOKEN_TAG_SIZE ? outlen : CDSM_TOKEN_TAG_SIZE);
    memset(full, 0, sizeof(full));
    return (outlen >= CDSM_TOKEN_TAG_SIZE) ? 0 : -1;
}
