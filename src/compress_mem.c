#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <zlib.h>          // Pour la compression
#include <openssl/evp.h>   // Pour AES-256
#include <openssl/rand.h>
#include <openssl/sha.h>
#include "cdsm_common.h"

extern void Log(unsigned short int mode,char *message);
static __thread char buff[4096]; /* buffer de Logging thread-local */

static unsigned char *compress_and_encrypt(const void *input, size_t input_len, size_t *output_len, const unsigned char *key, const unsigned char *iv) {
    // Étape 1 : Compression avec zlib
    uLongf compressed_len = compressBound(input_len);
    unsigned char *compressed_data = malloc(compressed_len);
    if (!compressed_data) {
	snprintf(buff,sizeof(buff),"[compress_mem.c] Erreur d'allocation mémoire pour la compression [%s]", strerror(errno));
	Log(LOG_ERR,buff);
        return NULL;
    }

    if (compress(compressed_data, &compressed_len, input, input_len) != Z_OK) {
	snprintf(buff,sizeof(buff),"[compress_mem.c] Erreur lors de la compression [%s]", strerror(errno));
	Log(LOG_ERR,buff);
        free(compressed_data);
        return NULL;
    }

    // Étape 2 : Chiffrement avec AES-256-CBC
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
	snprintf(buff,sizeof(buff),"[compress_mem.c] Erreur lors de l'initialisation du contexte AES [%s]", strerror(errno));
	Log(LOG_ERR,buff);
        free(compressed_data);
        return NULL;
    }

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) != 1) {
	snprintf(buff,sizeof(buff),"[compress_mem.c] Erreur lors de l'initialisation AES-256-CBC [%s]", strerror(errno));
	Log(LOG_ERR,buff);
        EVP_CIPHER_CTX_free(ctx);
        free(compressed_data);
        return NULL;
    }

    int cipher_len = compressed_len + AES_BLOCK_SIZE; // Taille max après chiffrement
    unsigned char *cipher_data = malloc(cipher_len);
    if (!cipher_data) {
	snprintf(buff,sizeof(buff),"[compress_mem.c] Erreur d'allocation mémoire pour le chiffrement [%s]", strerror(errno));
	Log(LOG_ERR,buff);
        EVP_CIPHER_CTX_free(ctx);
        free(compressed_data);
        return NULL;
    }

    int len = 0;
    if (EVP_EncryptUpdate(ctx, cipher_data, &len, compressed_data, compressed_len) != 1) {
	snprintf(buff,sizeof(buff),"[compress_mem.c] Erreur lors du chiffrement des données [%s]", strerror(errno));
	Log(LOG_ERR,buff);
        EVP_CIPHER_CTX_free(ctx);
        free(compressed_data);
        free(cipher_data);
        return NULL;
    }
    
    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx, cipher_data + len, &final_len) != 1) {
	snprintf(buff,sizeof(buff),"[compress_mem.c] Erreur lors de la finalisation du chiffrement [%s]", strerror(errno));
	Log(LOG_ERR,buff);
        EVP_CIPHER_CTX_free(ctx);
        free(compressed_data);
        free(cipher_data);
        return NULL;
    }

    *output_len = len + final_len;

    // Libération des ressources
    EVP_CIPHER_CTX_free(ctx);
    free(compressed_data);

    return cipher_data;
}
/* API exportées */
void cdsm_derive_key_iv(unsigned char key[AES_KEY_SIZE], unsigned char iv[AES_BLOCK_SIZE]) {
    /* Dérivation déterministe à partir de token global */
    extern const char *token;
    const char *tok = token ? token : "cdsm-default-token";
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256((const unsigned char*)tok, strlen(tok), digest);
    memcpy(key, digest, AES_KEY_SIZE); /* 32 octets */
    /* IV = SHA256(token || ":iv") premiers 16 octets */
    unsigned char ivdigest[SHA256_DIGEST_LENGTH];
    char buf[256];
    snprintf(buf, sizeof(buf), "%s:iv", tok);
    SHA256((const unsigned char*)buf, strlen(buf), ivdigest);
    memcpy(iv, ivdigest, AES_BLOCK_SIZE);
}

unsigned char *cdsm_compress_encrypt(const void *input, size_t input_len, size_t *cipher_len,
                                     const unsigned char *key, const unsigned char *iv) {
    return compress_and_encrypt(input, input_len, cipher_len, key, iv);
}

