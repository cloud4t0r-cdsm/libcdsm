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

static unsigned char *compress_and_encrypt(const void *input, size_t input_len, size_t *output_len, const unsigned char *key, const unsigned char *iv,
                                           const unsigned char *aad, size_t aad_len) {
    if (!input || !output_len || !key || !iv) return NULL;
    if (aad_len > 0 && !aad) return NULL;
    if (input_len > CDSM_MAX_PLAIN_SIZE) {
        snprintf(buff,sizeof(buff),"[compress_mem.c] Taille d'entrée excessive (%zu > %llu)", input_len, CDSM_MAX_PLAIN_SIZE);
        Log(LOG_ERR,buff);
        return NULL;
    }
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

    // Étape 2 : Chiffrement avec AES-256-GCM
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
	snprintf(buff,sizeof(buff),"[compress_mem.c] Erreur lors de l'initialisation du contexte AES [%s]", strerror(errno));
	Log(LOG_ERR,buff);
        free(compressed_data);
        return NULL;
    }

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv) != 1) {
	snprintf(buff,sizeof(buff),"[compress_mem.c] Erreur lors de l'initialisation AES-256-GCM [%s]", strerror(errno));
	Log(LOG_ERR,buff);
        EVP_CIPHER_CTX_free(ctx);
        free(compressed_data);
        return NULL;
    }

    /* R-25 : authentifier le header (epoch, orig_size) en AAD. */
    if (aad_len > 0) {
        int aad_out = 0;
        if (EVP_EncryptUpdate(ctx, NULL, &aad_out, aad, (int)aad_len) != 1) {
            snprintf(buff,sizeof(buff),"[compress_mem.c] Erreur lors de l'ajout de l'AAD GCM [%s]", strerror(errno));
            Log(LOG_ERR,buff);
            EVP_CIPHER_CTX_free(ctx);
            free(compressed_data);
            return NULL;
        }
    }

    int cipher_len = (int)compressed_len + CDSM_AES_TAG_SIZE; /* GCM : len(chiffré) + tag */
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

    unsigned char tag[CDSM_AES_TAG_SIZE];
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, CDSM_AES_TAG_SIZE, tag) != 1) {
	snprintf(buff,sizeof(buff),"[compress_mem.c] Erreur lors de la récupération du tag GCM [%s]", strerror(errno));
	Log(LOG_ERR,buff);
        EVP_CIPHER_CTX_free(ctx);
        free(compressed_data);
        free(cipher_data);
        return NULL;
    }
    memcpy(cipher_data + len + final_len, tag, CDSM_AES_TAG_SIZE);

    *output_len = len + final_len + CDSM_AES_TAG_SIZE;

    // Libération des ressources
    EVP_CIPHER_CTX_free(ctx);
    free(compressed_data);

    return cipher_data;
}

unsigned char *cdsm_compress_encrypt(const void *input, size_t input_len, size_t *cipher_len,
                                     const unsigned char *key, const unsigned char *iv,
                                     const unsigned char *aad, size_t aad_len) {
    return compress_and_encrypt(input, input_len, cipher_len, key, iv, aad, aad_len);
}

