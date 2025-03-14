#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>          // Pour la compression
#include <openssl/evp.h>   // Pour AES-256
#include <openssl/rand.h>  // Pour la génération aléatoire
#include "cdsm_common.h"

unsigned char *compress_and_encrypt(const void *, size_t , size_t * , const unsigned char * , const unsigned char * ); 

// Fonction pour compresser et chiffrer une zone mémoire
unsigned char *compress_and_encrypt(const void *input, size_t input_len, size_t *output_len, const unsigned char *key, const unsigned char *iv) {
    // Étape 1 : Compression avec zlib
    uLongf compressed_len = compressBound(input_len);
    unsigned char *compressed_data = malloc(compressed_len);
    if (!compressed_data) {
        perror("Erreur d'allocation mémoire pour la compression");
        return NULL;
    }

    if (compress(compressed_data, &compressed_len, input, input_len) != Z_OK) {
        perror("Erreur lors de la compression");
        free(compressed_data);
        return NULL;
    }

    // Étape 2 : Chiffrement avec AES-256-CBC
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        perror("Erreur lors de l'initialisation du contexte AES");
        free(compressed_data);
        return NULL;
    }

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) != 1) {
        perror("Erreur lors de l'initialisation AES-256-CBC");
        EVP_CIPHER_CTX_free(ctx);
        free(compressed_data);
        return NULL;
    }

    int cipher_len = compressed_len + AES_BLOCK_SIZE; // Taille max après chiffrement
    unsigned char *cipher_data = malloc(cipher_len);
    if (!cipher_data) {
        perror("Erreur d'allocation mémoire pour le chiffrement");
        EVP_CIPHER_CTX_free(ctx);
        free(compressed_data);
        return NULL;
    }

    int len = 0;
    if (EVP_EncryptUpdate(ctx, cipher_data, &len, compressed_data, compressed_len) != 1) {
        perror("Erreur lors du chiffrement des données");
        EVP_CIPHER_CTX_free(ctx);
        free(compressed_data);
        free(cipher_data);
        return NULL;
    }
    
    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx, cipher_data + len, &final_len) != 1) {
        perror("Erreur lors de la finalisation du chiffrement");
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

/*int main() {
    // Exemple d'utilisation
    const char *data = "Ceci est un exemple de données à compresser et chiffrer.";
    size_t data_len = strlen(data);

    unsigned char key[AES_KEY_SIZE];
    unsigned char iv[AES_BLOCK_SIZE];

    // Génération aléatoire de la clé et du vecteur d'initialisation (IV)
    RAND_bytes(key, sizeof(key));
    RAND_bytes(iv, sizeof(iv));

    size_t encrypted_len;
    unsigned char *encrypted_data = compress_and_encrypt(data, data_len, &encrypted_len, key, iv);

    if (encrypted_data) {
        printf("Données compressées et chiffrées avec succès. Taille : %zu octets\n", encrypted_len);

        // Libération de la mémoire allouée dynamiquement
        free(encrypted_data);
    }

    return 0;
}*/

