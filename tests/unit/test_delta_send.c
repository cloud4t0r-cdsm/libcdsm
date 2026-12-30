/* test_delta_send.c — proto v8 : émission des snapshots plein/delta.
 *
 * Appelle directement broadcast_shm_to_cluster() avec une table de pairs
 * factice (soi 127.0.0.1 + pair 127.0.0.2) et un serveur TCP local qui
 * déchiffre chaque trame reçue avec la clé de session :
 *  - 1re diffusion : plein (kind=0, kind + SHM) ;
 *  - mutations suivantes : delta (kind=1) plus petit, base_epoch/base_crc =
 *    état précédent, application sur l'état local = nouvel état ;
 *  - échec de connexion au pair : référence invalidée -> prochaine = plein ;
 *  - plafond CDSM_DELTA_MAX_STREAK : 8 deltas puis plein forcé ;
 *  - mode merge (merge_fn non NULL) : toujours plein ;
 *  - delta plus gros qu'un plein (octets alternés modifiés) : repli plein.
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

#define TEST_PORT 9856
#define TEST_SIZE 512
#define MAX_FRAMES 64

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
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(fd, 8) != 0) {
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
        int sel = select(s->fd + 1, &rf, NULL, NULL, &tv);
        if (sel <= 0) continue;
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

static int start_server(srv_t *s, pthread_t *th) {
    memset(s, 0, sizeof(*s));
    pthread_mutex_init(&s->lock, NULL);
    atomic_init(&s->stop, 0);
    s->fd = make_listener();
    if (s->fd < 0) return -1;
    return pthread_create(th, NULL, server_main, s);
}

static void stop_server(srv_t *s, pthread_t th) {
    atomic_store(&s->stop, 1);
    pthread_join(th, NULL);
    close(s->fd);
}

static int frame_count(srv_t *s) {
    pthread_mutex_lock(&s->lock);
    int c = s->count;
    pthread_mutex_unlock(&s->lock);
    return c;
}

static int wait_frames(srv_t *s, int want, const char *label) {
    for (int i = 0; i < 300; i++) {
        if (frame_count(s) >= want) return 1;
        usleep(10000);
    }
    printf("FAIL timeout %s (attendu %d, recu %d)\n", label, want, frame_count(s));
    fails++;
    return 0;
}

/* Déchiffre une trame reçue et rend le payload interne (à free). */
static int decode_frame(const unsigned char *fr, size_t flen, const unsigned char *sess,
                        uint64_t *epoch_out, uint32_t *orig_out,
                        unsigned char **inner_out, size_t *inner_len_out) {
    size_t header = sizeof(uint64_t) + sizeof(uint32_t) + sizeof(uint32_t) + CDSM_NONCE_WIRE_SIZE;
    if (flen <= header) return -1;
    uint64_t epoch = cdsm_get_le64(fr);
    uint32_t orig = cdsm_get_le32(fr + 8);
    uint32_t cipher_len = cdsm_get_le32(fr + 12);
    if (header + cipher_len != flen) return -1;
    const unsigned char *nonce = fr + 16;
    const unsigned char *cipher = fr + header;
    unsigned char key[32], iv[CDSM_AES_GCM_IV_SIZE];
    if (cdsm_derive_frame_key(sess, nonce, CDSM_NONCE_WIRE_SIZE, key) != 0) return -1;
    if (cdsm_derive_frame_iv(sess, nonce, CDSM_NONCE_WIRE_SIZE, iv) != 0) return -1;
    unsigned char aad[CDSM_AAD_SIZE];
    cdsm_build_aad(aad, epoch, orig);
    size_t plen = (size_t)orig + 1u;
    unsigned char *plain = cdsm_decrypt_uncompress(cipher, cipher_len, &plen, key, iv,
                                                   (size_t)orig + 1u, aad, sizeof(aad));
    if (!plain) return -1;
    *epoch_out = epoch;
    *orig_out = orig;
    *inner_out = plain;
    *inner_len_out = plen;
    return 0;
}

static int fake_merge(void *ctx, const unsigned char *remote, size_t remote_len) {
    (void)ctx; (void)remote; (void)remote_len;
    return 0;
}

int main(void) {
    cdsm_log_silent = 1;
    token = "SENDTEST";
    cidr = "127.0.0.0/8";
    port = TEST_PORT;

    const unsigned char sess_key[32] = {
        0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,0x40,
        0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,0x50
    };
    const unsigned char iid[16] = { 9,8,7,6,5,4,3,2,1,0,1,2,3,4,5,6 };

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
    pthread_t th;
    if (start_server(&srv, &th) != 0) {
        printf("FAIL start_server\n");
        return 1;
    }

    unsigned char A[TEST_SIZE], B[TEST_SIZE], C[TEST_SIZE], D[TEST_SIZE], E[TEST_SIZE];
    for (int i = 0; i < TEST_SIZE; i++) A[i] = (unsigned char)(i * 7 + 3);
    memcpy(B, A, TEST_SIZE);
    B[20] ^= 0xFF; B[21] ^= 0x0F; B[22] ^= 0xAA; B[23] ^= 0x55;
    memcpy(C, B, TEST_SIZE); C[300] ^= 0x42;
    memcpy(D, C, TEST_SIZE); D[1] ^= 0x01;
    memcpy(E, D, TEST_SIZE); E[400] ^= 0x80;

    /* 1) Première diffusion -> plein. */
    broadcast_shm_to_cluster(&inst, A, TEST_SIZE, 1);
    wait_frames(&srv, 1, "diffusion 1");
    uint64_t fe = 0; uint32_t fo = 0; size_t il = 0;
    unsigned char *inner = NULL;
    check(decode_frame(srv.frames[0], srv.lens[0], sess_key, &fe, &fo, &inner, &il) == 0,
          "decode trame 1");
    check(fe == 1 && fo == TEST_SIZE && cdsm_payload_kind(inner, il) == CDSM_PAYLOAD_FULL,
          "diffusion 1 : plein");
    check(cdsm_payload_full_ok(inner, il, TEST_SIZE) && memcmp(inner + 1, A, TEST_SIZE) == 0,
          "diffusion 1 : contenu A");
    free(inner);
    check(__atomic_load_n(&inst.stat_snapshots_sent, __ATOMIC_RELAXED) == 1 &&
          __atomic_load_n(&inst.stat_delta_sent, __ATOMIC_RELAXED) == 0,
          "stats diffusion 1");

    /* 2) Mutation A -> B -> delta base A. */
    broadcast_shm_to_cluster(&inst, B, TEST_SIZE, 2);
    wait_frames(&srv, 2, "diffusion 2");
    inner = NULL;
    check(decode_frame(srv.frames[1], srv.lens[1], sess_key, &fe, &fo, &inner, &il) == 0,
          "decode trame 2");
    uint64_t be = 0; uint32_t bc = 0;
    check(fe == 2 && cdsm_payload_kind(inner, il) == CDSM_PAYLOAD_DELTA, "diffusion 2 : delta");
    check(cdsm_payload_delta_parse(inner, il, TEST_SIZE, &be, &bc) == 0, "diffusion 2 : parse");
    check(be == 1 && bc == (uint32_t)calculate_crc32(A, TEST_SIZE), "diffusion 2 : base A");
    unsigned char state[TEST_SIZE];
    memcpy(state, A, TEST_SIZE);
    check(cdsm_payload_delta_apply(state, TEST_SIZE, inner, il) == 0 &&
          memcmp(state, B, TEST_SIZE) == 0, "diffusion 2 : delta applique = B");
    free(inner);
    check(__atomic_load_n(&inst.stat_delta_sent, __ATOMIC_RELAXED) == 1, "stats diffusion 2");

    /* 3) Mutation B -> C -> delta base B. */
    broadcast_shm_to_cluster(&inst, C, TEST_SIZE, 3);
    wait_frames(&srv, 3, "diffusion 3");
    inner = NULL;
    check(decode_frame(srv.frames[2], srv.lens[2], sess_key, &fe, &fo, &inner, &il) == 0 &&
          cdsm_payload_kind(inner, il) == CDSM_PAYLOAD_DELTA, "diffusion 3 : delta");
    check(cdsm_payload_delta_parse(inner, il, TEST_SIZE, &be, &bc) == 0 &&
          be == 2 && bc == (uint32_t)calculate_crc32(B, TEST_SIZE), "diffusion 3 : base B");
    memcpy(state, B, TEST_SIZE);
    check(cdsm_payload_delta_apply(state, TEST_SIZE, inner, il) == 0 &&
          memcmp(state, C, TEST_SIZE) == 0, "diffusion 3 : delta applique = C");
    free(inner);
    check(__atomic_load_n(&inst.stat_delta_sent, __ATOMIC_RELAXED) == 2, "stats diffusion 3");

    /* 4) Échec de connexion (serveur arrêté) : rien envoyé, référence invalidée. */
    stop_server(&srv, th);
    broadcast_shm_to_cluster(&inst, D, TEST_SIZE, 4);
    check(__atomic_load_n(&inst.stat_snapshots_sent, __ATOMIC_RELAXED) == 3 &&
          __atomic_load_n(&inst.stat_delta_sent, __ATOMIC_RELAXED) == 2,
          "echec de diffusion : compteurs inchanges");

    /* 5) Serveur relancé : la diffusion suivante repart en plein. */
    if (start_server(&srv, &th) != 0) { printf("FAIL restart_server\n"); return 1; }
    broadcast_shm_to_cluster(&inst, E, TEST_SIZE, 5);
    wait_frames(&srv, 1, "diffusion apres echec");
    inner = NULL;
    check(decode_frame(srv.frames[0], srv.lens[0], sess_key, &fe, &fo, &inner, &il) == 0 &&
          cdsm_payload_kind(inner, il) == CDSM_PAYLOAD_FULL, "apres echec : plein");
    memcpy(state, E, TEST_SIZE);
    free(inner);
    check(__atomic_load_n(&inst.stat_delta_sent, __ATOMIC_RELAXED) == 2, "apres echec : pas de delta");

    /* 6) Plafond CDSM_DELTA_MAX_STREAK : 8 deltas puis plein forcé. */
    unsigned char cur[TEST_SIZE];
    memcpy(cur, E, TEST_SIZE);
    int idx = 1;
    for (unsigned k = 1; k <= CDSM_DELTA_MAX_STREAK + 1u; k++) {
        cur[(k * 37u) % TEST_SIZE] ^= 0x5A;
        broadcast_shm_to_cluster(&inst, cur, TEST_SIZE, 5 + k);
        wait_frames(&srv, idx + 1, "diffusion streak");
        inner = NULL;
        check(decode_frame(srv.frames[idx], srv.lens[idx], sess_key, &fe, &fo, &inner, &il) == 0,
              "streak : decode");
        int kind = cdsm_payload_kind(inner, il);
        if (k <= CDSM_DELTA_MAX_STREAK) {
            check(kind == CDSM_PAYLOAD_DELTA, "streak : delta attendu");
            unsigned char next[TEST_SIZE];
            memcpy(next, cur, TEST_SIZE);
            next[(k * 37u) % TEST_SIZE] ^= 0x5A; /* annule la mutation pour retrouver l'etat precedent */
            check(cdsm_payload_delta_apply(next, TEST_SIZE, inner, il) == 0 &&
                  memcmp(next, cur, TEST_SIZE) == 0, "streak : delta coherent");
        } else {
            check(kind == CDSM_PAYLOAD_FULL, "streak : plein force apres le plafond");
            check(cdsm_payload_full_ok(inner, il, TEST_SIZE) &&
                  memcmp(inner + 1, cur, TEST_SIZE) == 0, "streak : plein = etat courant");
        }
        free(inner);
        idx++;
    }

    /* 7) Mode merge : toujours plein. */
    memcpy(state, cur, TEST_SIZE);
    pthread_mutex_lock(&inst.lock);
    inst.merge_fn = fake_merge;
    pthread_mutex_unlock(&inst.lock);
    state[5] ^= 0x99;
    broadcast_shm_to_cluster(&inst, state, TEST_SIZE, 30);
    wait_frames(&srv, idx + 1, "diffusion merge");
    inner = NULL;
    check(decode_frame(srv.frames[idx], srv.lens[idx], sess_key, &fe, &fo, &inner, &il) == 0 &&
          cdsm_payload_kind(inner, il) == CDSM_PAYLOAD_FULL, "mode merge : plein");
    free(inner);
    idx++;
    pthread_mutex_lock(&inst.lock);
    inst.merge_fn = NULL;
    pthread_mutex_unlock(&inst.lock);

    /* 8) Delta plus gros que le plein -> repli plein. */
    broadcast_shm_to_cluster(&inst, state, TEST_SIZE, 31); /* etablit la base */
    wait_frames(&srv, idx + 1, "base avant repli");
    idx++;
    unsigned char alt[TEST_SIZE];
    for (int i = 0; i < TEST_SIZE; i++) alt[i] = (unsigned char)(state[i] ^ (i & 1));
    broadcast_shm_to_cluster(&inst, alt, TEST_SIZE, 32);
    wait_frames(&srv, idx + 1, "diffusion repli plein");
    inner = NULL;
    check(decode_frame(srv.frames[idx], srv.lens[idx], sess_key, &fe, &fo, &inner, &il) == 0 &&
          cdsm_payload_kind(inner, il) == CDSM_PAYLOAD_FULL &&
          cdsm_payload_full_ok(inner, il, TEST_SIZE) &&
          memcmp(inner + 1, alt, TEST_SIZE) == 0,
          "delta trop gros : repli plein");
    free(inner);

    stop_server(&srv, th);
    for (int i = 0; i < srv.count; i++) free(srv.frames[i]);
    pthread_mutex_destroy(&srv.lock);
    pthread_mutex_destroy(&inst.lock);
    cdsm_sessions_free();
    cdsm_peers_free();

    if (fails) { printf("test_delta_send : %d FAIL\n", fails); return 1; }
    printf("test_delta_send : PASS\n");
    return 0;
}
