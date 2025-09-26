#include "cdsm_crypto.h"
#include <string.h>
#include <openssl/sha.h>
#include <openssl/opensslv.h>
#include <openssl/evp.h>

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
