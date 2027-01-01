/* test_delta_frag.c — proto v9 : émission fragmentée (broadcast_shm_to_cluster).
 *
 * Sur une SHM de 150 000 octets (> 2 × 64 Kio) :
 *  - snapshot plein initial -> 3 trames FRAGMENT, réassemblées = plein exact ;
 *  - petite mutation -> delta non fragmenté (1 trame DELTA) ;
 *  - grosse mutation contiguë (~100 Ko) -> delta fragmenté (2 trames
 *    FRAGMENT), réassemblé puis appliqué = nouvel état.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <zlib.h>
#include "cdsm_common.h"
#include "cdsm_proto.h"
#include "cdsm_delta.h"
#include "cdsm_sessions.h"

extern void broadcast_shm_to_cluster(cdsm_shm_info_t *inst, void *data, size_t size,
                                     unsigned long long epoch);
extern unsigned long calculate_crc32(const void *, size_t);

#define TEST_PORT 9858
#define TEST_SIZE (150000u)
#define MAX_FRAMES 32

static int fails = 0;
static void check(int cond, const char *label) {
    if (!cond) { printf("FAIL %s\n", label); fails++; }
}

typedef struct {
    pthread_mutex_t lock;
    int count;
    unsigned char *frames[MAX_FRAMES];
    size_t lens[MAX_FRAMES];
    atomic_int stop;
    int fd;
} srv_t;

static int make_listener(void) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(TEST_PORT);
    inet_pton(AF_INET, "127.0.0.2", &a.sin_addr);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(fd, 16) != 0) {
        close(fd);
        return -1;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    return fd;
}

static void *server_main(void *arg) {
    srv_t *s = arg;
    while (!atomic_load(&s->stop)) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(s->fd, &rf);
        struct timeval tv = { 0, 100000 };
        if (select(s->fd + 1, &rf, NULL, NULL, &tv) <= 0) continue;
        int cfd = accept(s->fd, NULL, NULL);
        if (cfd < 0) continue;
        struct timeval rtv = { 2, 0 };
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
        void *buf = NULL;
        ssize_t r = cdsm_recv_block_max(cfd, &buf, 1u << 20);
        close(cfd);
        if (r > 0) {
            pthread_mutex_lock(&s->lock);
            if (s->count < MAX_FRAMES) {
                s->frames[s->count] = buf;
                s->lens[s->count] = (size_t)r;
                s->count++;
                buf = NULL;
            }
            pthread_mutex_unlock(&s->lock);
            free(buf);
        }
    }
    return NULL;
}

static int wait_frames(srv_t *s, int want, const char *label) {
    for (int i = 0; i < 400; i++) {
        pthread_mutex_lock(&s->lock);
        int c = s->count;
        pthread_mutex_unlock(&s->lock);
        if (c >= want) return 1;
        usleep(10000);
    }
    printf("FAIL timeout %s\n", label);
    fails++;
    return 0;
}

static int decode_frame(const unsigned char *fr, size_t flen, const unsigned char *sess,
                        uint64_t *epoch_out, uint32_t *orig_out,
                        unsigned char **inner_out, size_t *inner_len_out) {
    size_t header = 32;
    if (flen <= header) return -1;
    uint64_t epoch = cdsm_get_le64(fr);
    uint32_t orig = cdsm_get_le32(fr + 8);
    uint32_t cipher_len = cdsm_get_le32(fr + 12);
    if (header + cipher_len != flen) return -1;
    const unsigned char *nonce = fr + 16;
    unsigned char key[32], iv[CDSM_AES_GCM_IV_SIZE];
    if (cdsm_derive_frame_key(sess, nonce, CDSM_NONCE_WIRE_SIZE, key) != 0) return -1;
    if (cdsm_derive_frame_iv(sess, nonce, CDSM_NONCE_WIRE_SIZE, iv) != 0) return -1;
    unsigned char aad[CDSM_AAD_SIZE];
    cdsm_build_aad(aad, epoch, orig);
    size_t cap = (size_t)orig + 1u;
    if (cap < (size_t)CDSM_FRAG_HEADER_SIZE + CDSM_FRAG_CHUNK_SIZE)
        cap = (size_t)CDSM_FRAG_HEADER_SIZE + CDSM_FRAG_CHUNK_SIZE;
    size_t plen = cap;
    unsigned char *plain = cdsm_decrypt_uncompress(fr + header, cipher_len, &plen, key, iv,
                                                   cap, aad, sizeof(aad));
    if (!plain) return -1;
    *epoch_out = epoch;
    *orig_out = orig;
    *inner_out = plain;
    *inner_len_out = plen;
    return 0;
}

int main(void) {
    cdsm_log_silent = 1;
    token = "FRAGTEST";
    cidr = "127.0.0.0/8";
    port = TEST_PORT;

    const unsigned char sess_key[32] = {
        0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f,0x60,
        0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,0x6b,0x6c,0x6d,0x6e,0x6f,0x70
    };
    const unsigned char iid[16] = { 3,1,4,1,5,9,2,6,5,3,5,8,9,7,9,3 };

    cdsm_peers_free();
    CDSM_GLOBALS_WRLOCK();
    cdsm_peers = calloc(2, sizeof(cdsm_peer_t));
    if (!cdsm_peers) { CDSM_GLOBALS_WRUNLOCK(); printf("FAIL alloc peers\n"); return 1; }
    snprintf(cdsm_peers[0].ip, sizeof(cdsm_peers[0].ip), "%s", "127.0.0.1");
    snprintf(cdsm_peers[1].ip, sizeof(cdsm_peers[1].ip), "%s", "127.0.0.2");
    cdsm_peer_count = 2;
    CDSM_GLOBALS_WRUNLOCK();

    cdsm_sessions_free();
    cdsm_sessions_store("127.0.0.2", iid, sess_key);

    cdsm_shm_info_t inst;
    memset(&inst, 0, sizeof(inst));
    pthread_mutex_init(&inst.lock, NULL);

    srv_t srv;
    memset(&srv, 0, sizeof(srv));
    pthread_mutex_init(&srv.lock, NULL);
    atomic_init(&srv.stop, 0);
    srv.fd = make_listener();
    pthread_t th;
    if (srv.fd < 0 || pthread_create(&th, NULL, server_main, &srv) != 0) {
        printf("FAIL serveur\n");
        return 1;
    }

    unsigned char *A = malloc(TEST_SIZE);
    unsigned char *B = malloc(TEST_SIZE);
    unsigned char *C = malloc(TEST_SIZE);
    unsigned char *re = malloc(TEST_SIZE + 1);
    if (!A || !B || !C || !re) { printf("FAIL alloc\n"); return 1; }
    for (size_t i = 0; i < TEST_SIZE; i++) A[i] = (unsigned char)(i * 7 + 3);
    memcpy(B, A, TEST_SIZE);
    B[10] ^= 0xFF; B[11] ^= 0x0F; B[12] ^= 0xAA; B[13] ^= 0x55;
    memcpy(C, B, TEST_SIZE);
    for (size_t i = 5000; i < 105000; i++) C[i] ^= 0x5A;

    /* 1) Plein fragmenté : 3 trames FRAGMENT. */
    unsigned frag_expected = cdsm_frag_total_for(TEST_SIZE + 1u);
    check(frag_expected == 3, "total fragments plein attendu = 3");
    broadcast_shm_to_cluster(&inst, A, TEST_SIZE, 1);
    wait_frames(&srv, (int)frag_expected, "trames plein fragmente");
    int idx = 0;
    size_t got = 0;
    int seen[3] = { 0, 0, 0 };
    for (unsigned f = 0; f < frag_expected; f++, idx++) {
        uint64_t fe = 0; uint32_t fo = 0; size_t il = 0;
        unsigned char *inner = NULL;
        check(decode_frame(srv.frames[idx], srv.lens[idx], sess_key, &fe, &fo, &inner, &il) == 0,
              "decode fragment plein");
        check(fe == 1 && fo == TEST_SIZE, "fragment plein epoch/orig");
        check(cdsm_payload_kind(inner, il) == CDSM_PAYLOAD_FRAGMENT, "kind fragment");
        cdsm_frag_view_t v;
        check(cdsm_frag_parse(inner, il, TEST_SIZE + 1u, &v) == 0, "parse fragment");
        if (v.index < 3) { seen[v.index] = 1; memcpy(re + v.offset, v.chunk, v.chunk_len); got += v.chunk_len; }
        free(inner);
    }
    check(seen[0] && seen[1] && seen[2] && got == TEST_SIZE + 1u, "3 fragments recus");
    check(cdsm_payload_kind(re, got) == CDSM_PAYLOAD_FULL &&
          cdsm_payload_full_ok(re, got, TEST_SIZE) && memcmp(re + 1, A, TEST_SIZE) == 0,
          "plein reassemble = A");
    check(__atomic_load_n(&inst.stat_delta_sent, __ATOMIC_RELAXED) == 0 &&
          __atomic_load_n(&inst.stat_snapshots_sent, __ATOMIC_RELAXED) == 1,
          "stats plein fragmente");

    /* 2) Petite mutation : delta non fragmenté (1 trame DELTA). */
    broadcast_shm_to_cluster(&inst, B, TEST_SIZE, 2);
    wait_frames(&srv, idx + 1, "trame delta courte");
    uint64_t fe = 0; uint32_t fo = 0; size_t il = 0;
    unsigned char *inner = NULL;
    check(decode_frame(srv.frames[idx], srv.lens[idx], sess_key, &fe, &fo, &inner, &il) == 0,
          "decode delta courte");
    check(fe == 2 && cdsm_payload_kind(inner, il) == CDSM_PAYLOAD_DELTA, "delta non fragmente");
    uint64_t be = 0; uint32_t bc = 0;
    check(cdsm_payload_delta_parse(inner, il, TEST_SIZE, &be, &bc) == 0 &&
          be == 1 && bc == (uint32_t)calculate_crc32(A, TEST_SIZE), "base delta courte = A");
    unsigned char *state = malloc(TEST_SIZE);
    if (state) {
        memcpy(state, A, TEST_SIZE);
        check(cdsm_payload_delta_apply(state, TEST_SIZE, inner, il) == 0 &&
              memcmp(state, B, TEST_SIZE) == 0, "delta courte applique = B");
        free(state);
    }
    free(inner);
    idx++;

    /* 3) Grosse mutation contiguë : delta fragmenté (2 trames FRAGMENT). */
    broadcast_shm_to_cluster(&inst, C, TEST_SIZE, 3);
    wait_frames(&srv, idx + 2, "trames delta fragmente");
    int frag2 = 0;
    memset(re, 0, TEST_SIZE + 1);
    got = 0;
    for (int f = 0; f < 2; f++, idx++) {
        inner = NULL;
        check(decode_frame(srv.frames[idx], srv.lens[idx], sess_key, &fe, &fo, &inner, &il) == 0,
              "decode delta fragmente");
        check(fe == 3 && cdsm_payload_kind(inner, il) == CDSM_PAYLOAD_FRAGMENT,
              "delta fragmente : fragment");
        cdsm_frag_view_t v;
        check(cdsm_frag_parse(inner, il, TEST_SIZE + 1u, &v) == 0, "parse fragment delta");
        if (v.total == 2) {
            frag2 = 1;
            memcpy(re + v.offset, v.chunk, v.chunk_len);
            got += v.chunk_len;
        }
        free(inner);
    }
    check(frag2 == 1, "delta fragmente en 2 fragments");
    check(cdsm_payload_kind(re, got) == CDSM_PAYLOAD_DELTA, "delta reassemble");
    check(cdsm_payload_delta_parse(re, got, TEST_SIZE, &be, &bc) == 0 &&
          be == 2 && bc == (uint32_t)calculate_crc32(B, TEST_SIZE),
          "base delta fragmente = B");
    state = malloc(TEST_SIZE);
    if (state) {
        memcpy(state, B, TEST_SIZE);
        check(cdsm_payload_delta_apply(state, TEST_SIZE, re, got) == 0 &&
              memcmp(state, C, TEST_SIZE) == 0, "delta fragmente applique = C");
        free(state);
    }
    check(__atomic_load_n(&inst.stat_delta_sent, __ATOMIC_RELAXED) == 2, "stats delta fragmente");

    atomic_store(&srv.stop, 1);
    pthread_join(th, NULL);
    close(srv.fd);
    for (int i = 0; i < srv.count; i++) free(srv.frames[i]);
    pthread_mutex_destroy(&srv.lock);
    pthread_mutex_destroy(&inst.lock);
    cdsm_sessions_free();
    cdsm_peers_free();

    if (fails) { printf("test_delta_frag : %d FAIL\n", fails); return 1; }
    printf("test_delta_frag : PASS\n");
    return 0;
}
