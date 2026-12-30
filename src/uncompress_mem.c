#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>          // Pour la décompression
#include <openssl/evp.h>   // Pour AES-256
#include <openssl/rand.h>
#include "cdsm_common.h"
#include "cdsm_crypto.h"

static unsigned char *decrypt_and_uncompress(const void *, size_t , size_t *, const unsigned char *, const unsigned char *, const unsigned char *, size_t);

/* R-17 : journaliser via Log() (fichiers) et non perror() (stderr seul,
   souvent perdu pour un démon). Les erreurs OpenSSL ne renseignent pas
   errno : le message reste explicite sans lui. */
extern void Log(unsigned short int mode, char *message);
static __thread char logbuff[512];
static void log_uncompress_error(const char *msg) {
    snprintf(logbuff, sizeof(logbuff), "[uncompress_mem.c] %s", msg);
    Log(LOG_ERR, logbuff);
}

// Fonction pour déchiffrer et décompresser une zone mémoire
static unsigned char *decrypt_and_uncompress(const void *input, size_t input_len, size_t *output_len, const unsigned char *key, const unsigned char *iv,
                                             const unsigned char *aad, size_t aad_len) {
    // Étape 1 : Déchiffrement avec AES-256-GCM
    if (input_len < CDSM_AES_TAG_SIZE) {
        // buffer plus court qu'un seul tag : invalide
        return NULL;
    }
    size_t ciphertext_len = input_len - CDSM_AES_TAG_SIZE;
    const unsigned char *tag = (const unsigned char *)input + ciphertext_len;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        log_uncompress_error("Allocation du contexte AES impossible");
        return NULL;
    }

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv) != 1) {
        log_uncompress_error("Echec de l'initialisation AES-256-GCM");
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, CDSM_AES_GCM_IV_SIZE, NULL) != 1) {
        log_uncompress_error("Echec du reglage de la taille IV GCM");
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, CDSM_AES_TAG_SIZE, (void*)tag) != 1) {
        log_uncompress_error("Echec du reglage du tag GCM");
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }

    /* R-25 : AAD = header (epoch, orig_size), doit être identique à l'émission. */
    if (aad_len > 0) {
        if (!aad) {
            log_uncompress_error("AAD GCM absente");
            EVP_CIPHER_CTX_free(ctx);
            return NULL;
        }
        int aad_out = 0;
        if (EVP_DecryptUpdate(ctx, NULL, &aad_out, aad, (int)aad_len) != 1) {
            log_uncompress_error("Echec de l'ajout de l'AAD GCM");
            EVP_CIPHER_CTX_free(ctx);
            return NULL;
        }
    }

    size_t decrypted_len = ciphertext_len; // Taille max après déchiffrement
    unsigned char *decrypted_data = malloc(decrypted_len);
    if (!decrypted_data) {
        log_uncompress_error("Allocation memoire pour le dechiffrement impossible");
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }

    int len = 0;
    if (EVP_DecryptUpdate(ctx, decrypted_data, &len, input, ciphertext_len) != 1) {
        log_uncompress_error("Echec du dechiffrement des donnees");
        EVP_CIPHER_CTX_free(ctx);
        free(decrypted_data);
        return NULL;
    }

    int final_len = 0;
    if (EVP_DecryptFinal_ex(ctx, decrypted_data + len, &final_len) != 1) {
        log_uncompress_error("Echec de la finalisation du dechiffrement (tag GCM invalide ?)");
        EVP_CIPHER_CTX_free(ctx);
        free(decrypted_data);
        return NULL;
    }

    decrypted_len = len + final_len;

    // Libération du contexte
    EVP_CIPHER_CTX_free(ctx);

    // Étape 2 : Décompression avec zlib
    /* L'appelant fournira la taille réelle désirée via *output_len (original_len) */
    if ((*output_len) > CDSM_MAX_PLAIN_SIZE) {
        // H-6 : original_size du wire bornée (contrôle d'allocation)
        free(decrypted_data);
        return NULL;
    }
    uLongf expected = *output_len; /* capacity */
    unsigned char *uncompressed_data = malloc(expected);
    if (!uncompressed_data) {
        log_uncompress_error("Allocation memoire pour la decompression impossible");
        free(decrypted_data);
        return NULL;
    }
    if (uncompress(uncompressed_data, &expected, decrypted_data, decrypted_len) != Z_OK) {
        log_uncompress_error("Echec de la decompression zlib (taille insuffisante ou flux corrompu)");
        free(decrypted_data); free(uncompressed_data); return NULL;
    }
    free(decrypted_data);
    *output_len = expected;
    return uncompressed_data;
}

unsigned char *cdsm_decrypt_uncompress(const void *cipher, size_t cipher_len, size_t *plain_len,
                                       const unsigned char *key, const unsigned char *iv, size_t original_len,
                                       const unsigned char *aad, size_t aad_len) {
    /* Meme validation d'entree que cdsm_encrypt : sans elle, un appel avec
       cipher/plain_len/key/iv NULL dereference dans OpenSSL. */
    if (!cipher || !plain_len || !key || !iv) return NULL;
    if (aad_len > 0 && !aad) return NULL;
    *plain_len = original_len; /* capacité voulue */
    return decrypt_and_uncompress(cipher, cipher_len, plain_len, key, iv, aad, aad_len);
}

