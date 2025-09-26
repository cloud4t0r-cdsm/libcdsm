#ifndef CDSM_CRYPTO_H
#define CDSM_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* Calcule SHA256(nonce||token) dans out (32 octets). Retourne 0 si OK, -1 sinon. */
int cdsm_sha256_nonce_token(const unsigned char *nonce, size_t nonce_len, const char *token, unsigned char out[32]);

#endif /* CDSM_CRYPTO_H */
