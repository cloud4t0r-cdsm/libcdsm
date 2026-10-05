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

int cdsm_derive_key(const unsigned char *nonce, size_t nonce_len, unsigned char key[32]) {
    if (!nonce || !key) return -1;
    const char *tok = token ? token : "cdsm-default-token";
    return cdsm_sha256_nonce_token(nonce, nonce_len, tok, key);
}

int cdsm_derive_iv(const unsigned char *nonce, size_t nonce_len, unsigned char iv[CDSM_AES_GCM_IV_SIZE]) {
    if (!nonce || !iv) return -1;
    const char *tok = token ? token : "cdsm-default-token";
    unsigned char full[32];
    if (cdsm_sha256_nonce_token(nonce, nonce_len, tok, full) != 0) return -1;
    memcpy(iv, full, CDSM_AES_GCM_IV_SIZE);
    return 0;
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
