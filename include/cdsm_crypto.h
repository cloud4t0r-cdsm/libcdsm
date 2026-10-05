#ifndef CDSM_CRYPTO_H
#define CDSM_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* Constantes GCM (AES-256-GCM) */
#define CDSM_AES_GCM_IV_SIZE 12
#define CDSM_AES_TAG_SIZE 16
#define CDSM_NONCE_WIRE_SIZE 16 /* nonce aléatoire transmis dans le header inline */
#define CDSM_MAX_PLAIN_SIZE  (256ULL * 1024 * 1024) /* borne max données (dé)chiffrées / (dé)compressées */

/* Calcule SHA256(nonce||token) dans out (32 octets). Retourne 0 si OK, -1 sinon. */
int cdsm_sha256_nonce_token(const unsigned char *nonce, size_t nonce_len, const char *token, unsigned char out[32]);

/* Génère un nonce aléatoire de 16 octets. Retourne 0 si OK, -1 sinon. */
int cdsm_generate_nonce(unsigned char nonce[CDSM_NONCE_WIRE_SIZE]);

/* Génère un entier 64 bits aléatoire non nul (pour epoch initiale, etc.).
   Retourne 0 si OK, -1 sinon. */
int cdsm_generate_random_u64(uint64_t *out);

/* Dérive la clé AES-256 (32 octets) : SHA256(nonce || token). */
int cdsm_derive_key(const unsigned char *nonce, size_t nonce_len, unsigned char key[32]);

/* Dérive l'IV GCM (12 octets) : premiers 12 octets de SHA256(nonce || token). */
int cdsm_derive_iv(const unsigned char *nonce, size_t nonce_len, unsigned char iv[CDSM_AES_GCM_IV_SIZE]);

#define CDSM_TOKEN_TAG_SIZE 16

/* Calcule HMAC-SHA256(key=token, msg) tronqué à 16 octets dans out_tag. Retourne 0 si OK, -1 sinon. */
int cdsm_hmac_tag(const unsigned char *msg, size_t msg_len, const char *key, unsigned char out_tag[CDSM_TOKEN_TAG_SIZE]);

#endif /* CDSM_CRYPTO_H */
