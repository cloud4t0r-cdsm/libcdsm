/* test_compress.c — tests unitaires de compress_mem.c / uncompress_mem.c
 *
 * Couvre les chemins purs sans reseau :
 *  - aller-retour compress + encrypt + decrypt_uncompress (donnees binaires) ;
 *  - aller-retour cdsm_compress_encrypt ;
 *  - validation des arguments (NULL, AAD absente) ;
 *  - rejets : tag GCM altere, AAD differente, tampon trop court, capacite
 *    de sortie insuffisante, taille annoncee > CDSM_MAX_PLAIN_SIZE.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cdsm_common.h"
#include "cdsm_crypto.h"

static int fails = 0;

static void check(int cond, const char *label) {
    if (!cond) { printf("FAIL %s\n", label); fails++; }
}

int main(void) {
    cdsm_log_silent = 1;

    unsigned char key[32];
    unsigned char iv[CDSM_AES_GCM_IV_SIZE];
    unsigned char aad[8];
    for (int i = 0; i < 32; i++) key[i] = (unsigned char)(i * 7 + 3);
    for (int i = 0; i < CDSM_AES_GCM_IV_SIZE; i++) iv[i] = (unsigned char)(0xA0 + i);
    for (int i = 0; i < 8; i++) aad[i] = (unsigned char)(i + 1);

    size_t n = 4096;
    unsigned char *plain = malloc(n);
    check(plain != NULL, "malloc plain");
    if (!plain) return 1;
    for (size_t i = 0; i < n; i++) plain[i] = (unsigned char)((i * 31) & 0xFF);

    /* Aller-retour compress + encrypt + decrypt_uncompress. */
    size_t comp_len = 0;
    unsigned char *comp = cdsm_compress(plain, n, &comp_len);
    check(comp != NULL && comp_len > 0, "cdsm_compress OK");

    size_t cipher_len = 0;
    unsigned char *cipher = cdsm_encrypt(comp, comp_len, &cipher_len, key, iv, aad, sizeof(aad));
    check(cipher != NULL && cipher_len >= CDSM_AES_TAG_SIZE, "cdsm_encrypt OK");

    size_t plain_len = n;
    unsigned char *out = cdsm_decrypt_uncompress(cipher, cipher_len, &plain_len, key, iv, n, aad, sizeof(aad));
    check(out != NULL, "cdsm_decrypt_uncompress OK");
    if (out) {
        check(plain_len == n, "taille restituee");
        check(memcmp(out, plain, n) == 0, "contenu restitue");
        free(out);
    }

    /* Aller-retour combine. */
    size_t cipher2_len = 0;
    unsigned char *cipher2 = cdsm_compress_encrypt(plain, n, &cipher2_len, key, iv, aad, sizeof(aad));
    check(cipher2 != NULL, "cdsm_compress_encrypt OK");
    if (cipher2) {
        size_t plain2_len = n;
        unsigned char *out2 = cdsm_decrypt_uncompress(cipher2, cipher2_len, &plain2_len, key, iv, n, aad, sizeof(aad));
        check(out2 != NULL && plain2_len == n && memcmp(out2, plain, n) == 0,
              "aller-retour combine");
        free(out2);
    }

    /* Validation des arguments. */
    check(cdsm_compress(NULL, n, &comp_len) == NULL, "compress input NULL");
    check(cdsm_compress(plain, n, NULL) == NULL, "compress output_len NULL");
    check(cdsm_encrypt(NULL, comp_len, &cipher_len, key, iv, aad, sizeof(aad)) == NULL,
          "encrypt plain NULL");
    check(cdsm_encrypt(comp, comp_len, NULL, key, iv, aad, sizeof(aad)) == NULL,
          "encrypt cipher_len NULL");
    check(cdsm_encrypt(comp, comp_len, &cipher_len, NULL, iv, aad, sizeof(aad)) == NULL,
          "encrypt key NULL");
    check(cdsm_encrypt(comp, comp_len, &cipher_len, key, NULL, aad, sizeof(aad)) == NULL,
          "encrypt iv NULL");
    check(cdsm_encrypt(comp, comp_len, &cipher_len, key, iv, NULL, sizeof(aad)) == NULL,
          "encrypt aad_len>0 avec aad NULL");
    check(cdsm_compress_encrypt(NULL, n, &cipher2_len, key, iv, aad, sizeof(aad)) == NULL,
          "compress_encrypt input NULL");

    /* Rejets au dechiffrement/decompression. */
    if (cipher) {
        size_t pl = n;
        check(cdsm_decrypt_uncompress(cipher, cipher_len, &pl, key, iv, n, aad, sizeof(aad) - 1) == NULL,
              "AAD differente rejetee");
        if (cipher_len > 1) {
            unsigned char *bad = malloc(cipher_len);
            if (bad) {
                memcpy(bad, cipher, cipher_len);
                bad[cipher_len - 1] ^= 0xFF; /* tag GCM altere */
                pl = n;
                check(cdsm_decrypt_uncompress(bad, cipher_len, &pl, key, iv, n, aad, sizeof(aad)) == NULL,
                      "tag GCM altere rejete");
                memcpy(bad, cipher, cipher_len);
                bad[0] ^= 0xFF; /* ciphertext altere */
                pl = n;
                check(cdsm_decrypt_uncompress(bad, cipher_len, &pl, key, iv, n, aad, sizeof(aad)) == NULL,
                      "ciphertext altere rejete");
                free(bad);
            }
        }
        pl = n;
        check(cdsm_decrypt_uncompress(cipher, CDSM_AES_TAG_SIZE - 1, &pl, key, iv, n, aad, sizeof(aad)) == NULL,
              "tampon plus court que le tag rejete");
        pl = n;
        check(cdsm_decrypt_uncompress(NULL, cipher_len, &pl, key, iv, n, aad, sizeof(aad)) == NULL,
              "cipher NULL rejete");

        /* Capacite de sortie trop petite : zlib refuse (Z_BUF_ERROR). */
        pl = 8;
        unsigned char *small = cdsm_decrypt_uncompress(cipher, cipher_len, &pl, key, iv, 8, aad, sizeof(aad));
        check(small == NULL, "capacite de sortie insuffisante rejetee");
        free(small);

        /* Taille annoncee au-dela de CDSM_MAX_PLAIN_SIZE : rejet avant malloc. */
        pl = CDSM_MAX_PLAIN_SIZE + 1;
        unsigned char *huge = cdsm_decrypt_uncompress(cipher, cipher_len, &pl, key, iv,
                                                      CDSM_MAX_PLAIN_SIZE + 1, aad, sizeof(aad));
        check(huge == NULL, "original_len > CDSM_MAX_PLAIN_SIZE rejete");
        free(huge);

        check(cdsm_decrypt_uncompress(cipher, cipher_len, &pl, key, iv, n, NULL, sizeof(aad)) == NULL,
              "decrypt aad_len>0 avec aad NULL rejete");
    }

    free(cipher2);
    free(cipher);
    free(comp);
    free(plain);

    if (fails) { printf("test_compress : %d FAIL\n", fails); return 1; }
    printf("test_compress : PASS\n");
    return 0;
}
