/* fuzz_frame.c — fuzzing du parseur de trame et du déchiffrement.
 *
 * Deux chemins par entrée :
 *   1. `cdsm_recv_block_max()` sur un socketpair : header de transport
 *      (magic/version/type/len/crc32), bornes de taille, allocation.
 *   2. parsing « brut » des 32 octets de header crypto + déchiffrement
 *      `cdsm_decrypt_uncompress()` avec un secret fixe et l'AAD v5.
 *
 * Le second chemin est indépendant du CRC de transport : il atteint GCM et
 * zlib même sur des entrées mutées. `cdsm_log_silent = 1` évite un fichier de
 * log par itération.
 *
 * Build libFuzzer (clang) :
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined \
 *     -DFUZZ_USE_LIBFUZZER -Iinclude tests/fuzz/fuzz_frame.c \
 *     tous les .c de src/ sauf sample, cdsm_view, cdsm_node \
 *     -lcrypto -lz -lpthread -o /tmp/fuzz_frame
 *
 * Build avec main (gcc), pour rejouer un fichier :
 *   gcc -g -O1 -fsanitize=address,undefined -Iinclude \
 *     tests/fuzz/fuzz_frame.c (mêmes sources) \
 *     -lcrypto -lz -lpthread -o /tmp/fuzz_frame_file
 *   /tmp/fuzz_frame_file mon_fichier
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include "cdsm_common.h"
#include "cdsm_crypto.h"
#include "cdsm_proto.h"

#define FUZZ_MAX_INPUT (64u * 1024u)
#define FUZZ_MAX_PLAIN (1024u * 1024u)   /* borne la mémoire par itération */

static void init_once(void) {
    static int done = 0;
    if (done) return;
    for (int i = 0; i < CDSM_SECRET_SIZE; i++) cdsm_secret[i] = (unsigned char)(0xA5 ^ i);
    cdsm_log_silent = 1;
    done = 1;
}

/* Path 1 : framing de transport. */
static void fuzz_transport(const uint8_t *data, size_t size) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return;
    struct timeval tv = { 0, 100000 }; /* 100 ms, garde-fou */
    setsockopt(sv[0], SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    size_t n = size > FUZZ_MAX_INPUT ? FUZZ_MAX_INPUT : size;
    (void)send(sv[0], data, n, MSG_NOSIGNAL);
    close(sv[0]);   /* EOF : toute longueur annoncée au-delà est tronquée */

    void *payload = NULL;
    /* Borne locale : évite qu'un en-tête muté fasse allouer 268 Mio. */
    ssize_t r = cdsm_recv_block_max(sv[1], &payload, FUZZ_MAX_INPUT);
    free(payload);
    close(sv[1]);
    (void)r;
}

/* Path 2 : header crypto + GCM + zlib, sans CRC de transport. */
static void fuzz_payload(const uint8_t *data, size_t size) {
    if (size < CDSM_CRYPTO_HEADER_SIZE) return;
    uint64_t epoch = cdsm_get_le64(data);
    uint32_t orig  = cdsm_get_le32(data + 8);
    uint32_t cipher = cdsm_get_le32(data + 12);
    const unsigned char *nonce = data + 16;
    size_t remaining = size - CDSM_CRYPTO_HEADER_SIZE;

    if (cipher != remaining) return;
    if (cipher < CDSM_AES_TAG_SIZE) return;
    if (orig == 0 || orig > FUZZ_MAX_PLAIN) return;

    unsigned char key[32], iv[CDSM_AES_GCM_IV_SIZE], aad[CDSM_AAD_SIZE];
    unsigned char session[32];
    for (int i = 0; i < 32; i++) session[i] = (unsigned char)(0x5A ^ i);
    if (cdsm_derive_frame_key(session, nonce, CDSM_NONCE_WIRE_SIZE, key) != 0) return;
    if (cdsm_derive_frame_iv(session, nonce, CDSM_NONCE_WIRE_SIZE, iv) != 0) return;
    cdsm_build_aad(aad, epoch, orig);

    size_t plain_len = orig;
    unsigned char *plain = cdsm_decrypt_uncompress(data + CDSM_CRYPTO_HEADER_SIZE,
                                                   cipher, &plain_len,
                                                   key, iv, orig, aad, sizeof(aad));
    free(plain);
}

/* Path 3 : aller-retour compression/chiffrement sur l'entrée. */
static void fuzz_roundtrip(const uint8_t *data, size_t size) {
    if (size > FUZZ_MAX_PLAIN) size = FUZZ_MAX_PLAIN;
    unsigned char key[32] = {0}, iv[CDSM_AES_GCM_IV_SIZE] = {0}, aad[CDSM_AAD_SIZE] = {0};
    size_t cipher_len = 0;
    unsigned char *cipher = cdsm_compress_encrypt(data, size, &cipher_len, key, iv, aad, sizeof(aad));
    if (!cipher) return;
    size_t plain_len = size;
    unsigned char *plain = cdsm_decrypt_uncompress(cipher, cipher_len, &plain_len, key, iv, size, aad, sizeof(aad));
    free(plain);
    free(cipher);
}

static void fuzz_one(const uint8_t *data, size_t size) {
    init_once();
    fuzz_transport(data, size);
    fuzz_payload(data, size);
    fuzz_roundtrip(data, size);
}

#ifdef FUZZ_USE_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    fuzz_one(data, size);
    return 0;
}
#else
static int run_buffer(const uint8_t *data, size_t size) {
    unsigned char *copy = malloc(size ? size : 1);
    if (!copy) return 1;
    memcpy(copy, data, size);
    fuzz_one(copy, size);
    free(copy);
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1) {
        FILE *f = fopen(argv[1], "rb");
        if (!f) { perror("fopen"); return 1; }
        if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return 1; }
        long n = ftell(f);
        if (n < 0) { fclose(f); return 1; }
        rewind(f);
        uint8_t *buf = malloc((size_t)n ? (size_t)n : 1);
        if (!buf) { fclose(f); return 1; }
        size_t got = fread(buf, 1, (size_t)n, f);
        fclose(f);
        int rc = run_buffer(buf, got);
        free(buf);
        return rc;
    }

    uint8_t buf[FUZZ_MAX_INPUT];
    size_t got = fread(buf, 1, sizeof(buf), stdin);
    return run_buffer(buf, got);
}
#endif
