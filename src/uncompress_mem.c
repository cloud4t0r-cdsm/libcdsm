#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>          // Pour la décompression
#include <openssl/evp.h>   // Pour AES-256
#include <openssl/rand.h>
#include "cdsm_common.h"
#include "cdsm_crypto.h"

static unsigned char *decrypt_and_uncompress(const void *, size_t , size_t *, const unsigned char *, const unsigned char *);

// Fonction pour déchiffrer et décompresser une zone mémoire
static unsigned char *decrypt_and_uncompress(const void *input, size_t input_len, size_t *output_len, const unsigned char *key, const unsigned char *iv) {
    // Étape 1 : Déchiffrement avec AES-256-GCM
    if (input_len < CDSM_AES_TAG_SIZE) {
        // buffer plus court qu'un seul tag : invalide
        return NULL;
    }
    size_t ciphertext_len = input_len - CDSM_AES_TAG_SIZE;
    const unsigned char *tag = (const unsigned char *)input + ciphertext_len;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        perror("Erreur lors de l'initialisation du contexte AES");
        return NULL;
    }

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv) != 1) {
        perror("Erreur lors de l'initialisation AES-256-GCM");
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, CDSM_AES_GCM_IV_SIZE, NULL) != 1) {
        perror("Erreur lors du réglage de la taille IV GCM");
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, CDSM_AES_TAG_SIZE, (void*)tag) != 1) {
        perror("Erreur lors du réglage du tag GCM");
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }

    size_t decrypted_len = ciphertext_len; // Taille max après déchiffrement
    unsigned char *decrypted_data = malloc(decrypted_len);
    if (!decrypted_data) {
        perror("Erreur d'allocation mémoire pour le déchiffrement");
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }

    int len = 0;
    if (EVP_DecryptUpdate(ctx, decrypted_data, &len, input, ciphertext_len) != 1) {
        perror("Erreur lors du déchiffrement des données");
        EVP_CIPHER_CTX_free(ctx);
        free(decrypted_data);
        return NULL;
    }

    int final_len = 0;
    if (EVP_DecryptFinal_ex(ctx, decrypted_data + len, &final_len) != 1) {
        perror("Erreur lors de la finalisation du déchiffrement");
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
        perror("alloc décompression");
        free(decrypted_data);
        return NULL;
    }
    if (uncompress(uncompressed_data, &expected, decrypted_data, decrypted_len) != Z_OK) {
        perror("Erreur lors de la décompression (taille insuffisante?)");
        free(decrypted_data); free(uncompressed_data); return NULL;
    }
    free(decrypted_data);
    *output_len = expected;
    return uncompressed_data;
}

unsigned char *cdsm_decrypt_uncompress(const void *cipher, size_t cipher_len, size_t *plain_len,
                                       const unsigned char *key, const unsigned char *iv, size_t original_len) {
    *plain_len = original_len; /* capacité voulue */
    return decrypt_and_uncompress(cipher, cipher_len, plain_len, key, iv);
}

