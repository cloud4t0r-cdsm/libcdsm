#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>          // Pour la décompression
#include <openssl/evp.h>   // Pour AES-256
#include "cdsm_common.h"

unsigned char *decrypt_and_uncompress(const void *, size_t , size_t *, const unsigned char *, const unsigned char *);

// Fonction pour déchiffrer et décompresser une zone mémoire
unsigned char *decrypt_and_uncompress(const void *input, size_t input_len, size_t *output_len, const unsigned char *key, const unsigned char *iv) {
    // Étape 1 : Déchiffrement avec AES-256-CBC
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        perror("Erreur lors de l'initialisation du contexte AES");
        return NULL;
    }

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) != 1) {
        perror("Erreur lors de l'initialisation AES-256-CBC");
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }

    int decrypted_len = input_len; // Taille max après déchiffrement
    unsigned char *decrypted_data = malloc(decrypted_len);
    if (!decrypted_data) {
        perror("Erreur d'allocation mémoire pour le déchiffrement");
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }

    int len = 0;
    if (EVP_DecryptUpdate(ctx, decrypted_data, &len, input, input_len) != 1) {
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
    uLongf uncompressed_len = decrypted_len * 2; // Taille max après décompression
    unsigned char *uncompressed_data = malloc(uncompressed_len);
    if (!uncompressed_data) {
        perror("Erreur d'allocation mémoire pour la décompression");
        free(decrypted_data);
        return NULL;
    }

    if (uncompress(uncompressed_data, &uncompressed_len, decrypted_data, decrypted_len) != Z_OK) {
        perror("Erreur lors de la décompression");
        free(decrypted_data);
        free(uncompressed_data);
        return NULL;
    }

    // Libération de la mémoire temporaire
    free(decrypted_data);

    *output_len = uncompressed_len;

    return uncompressed_data;
}

/*int main() {
    // Exemple d'utilisation
    const char *data = "Ceci est un exemple de données à compresser et chiffrer.";
    size_t data_len = strlen(data);

    unsigned char key[32]; // Clé AES-256
    unsigned char iv[16];  // Vecteur d'initialisation

    // Génération aléatoire de la clé et du vecteur d'initialisation (IV)
    RAND_bytes(key, sizeof(key));
    RAND_bytes(iv, sizeof(iv));

    // Compression et chiffrement (voir exemple précédent)
    size_t encrypted_len;
    unsigned char *encrypted_data = compress_and_encrypt(data, data_len, &encrypted_len, key, iv);

    if (encrypted_data) {
        size_t decrypted_len;
        unsigned char *decrypted_data = decrypt_and_uncompress(encrypted_data, encrypted_len, &decrypted_len, key, iv);

        if (decrypted_data) {
            printf("Données déchiffrées et décompressées avec succès. Taille : %zu octets\n", decrypted_len);

            // Affichage des données déchiffrées
            printf("Contenu : %.*s\n", (int)decrypted_len, decrypted_data);

            // Libération de la mémoire allouée dynamiquement
            free(decrypted_data);
        }

        free(encrypted_data);
    }

    return 0;
}*/

