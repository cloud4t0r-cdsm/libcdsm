/* test_refresh_frag.c — proto v9 : réception/réassemblage des snapshots
 * fragmentés dans update_shm().
 *
 * SHM factice de 150 000 octets (> 2 × 64 Kio) :
 *  - plein fragmenté (3 fragments) : rien appliqué avant le dernier, puis
 *    contenu/epoch corrects ;
 *  - delta fragmenté (2 fragments) : appliqué seulement au dernier ;
 *  - fragment dupliqué : ignoré sans casser le compteur ;
 *  - nouvelle epoch du même pair : l'assemblage incomplet précédent est
 *    abandonné au profit du nouveau ;
 *  - fragment mal formé (chiffré avec la bonne session) : rejeté, état inchangé.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <zlib.h>
#include "cdsm_common.h"
#include "cdsm_proto.h"
#include "cdsm_delta.h"
#include "cdsm_sessions.h"

extern void *update_shm(void *);
extern int establish_connection(connection_info_t *, const char *, int);
extern unsigned long calculate_crc32(const void *, size_t);

#define TEST_PORT 9859
#define TEST_SHM_SIZE 150000u

static cdsm_shm_info_t inst;
static unsigned char *shm_buf;
static pthread_mutex_t shm_mtx;
static int fails = 0;

static const unsigned char sess_key[32] = {
    0x71,0x72,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x7b,0x7c,0x7d,0x7e,0x7f,0x80,
    0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,0x90
};
static const unsigned char iid[16] = { 4,2,4,2,4,2,4,2,4,2,4,2,4,2,4,2 };

static void check(int cond, const char *label) {
    if (!cond) { printf("FAIL %s\n", label); fails++; }
}

static unsigned long stat_load(unsigned long *p) {
    return __atomic_load_n(p, __ATOMIC_RELAXED);
}

static int wait_stat(unsigned long *p, unsigned long want, const char *label) {
    for (int i = 0; i < 400; i++) {
        if (stat_load(p) >= want) return 1;
        usleep(10000);
    }
    printf("FAIL timeout %s (attendu %lu, lu %lu)\n", label, want, stat_load(p));
    fails++;
    return 0;
}

static unsigned long long get_epoch(void) {
    pthread_mutex_lock(&inst.lock);
    unsigned long long e = inst.shm_epoch;
    pthread_mutex_unlock(&inst.lock);
    return e;
}

static int send_payload(const void *payload, size_t len) {
    for (int attempt = 0; attempt < 100; attempt++) {
        connection_info_t ci;
        memset(&ci, 0, sizeof(ci));
        if (establish_connection(&ci, "127.0.0.1", TEST_PORT) == 0) {
            int rc = cdsm_send_block(ci.sockfd, payload, len);
            close(ci.sockfd);
            return rc;
        }
        usleep(50000);
    }
    return -1;
}

static unsigned char *build_frame(const unsigned char *inner, size_t inner_len,
                                  const unsigned char *sess, uint64_t epoch,
                                  uint32_t orig_size, size_t *out_len) {
    unsigned char nonce[CDSM_NONCE_WIRE_SIZE];
    unsigned char key[32], iv[CDSM_AES_GCM_IV_SIZE];
    if (cdsm_generate_nonce(nonce) != 0) return NULL;
    if (cdsm_derive_frame_key(sess, nonce, sizeof(nonce), key) != 0) return NULL;
    if (cdsm_derive_frame_iv(sess, nonce, sizeof(nonce), iv) != 0) return NULL;
    size_t comp_len = 0;
    unsigned char *comp = cdsm_compress(inner, inner_len, &comp_len);
    if (!comp) return NULL;
    unsigned char aad[CDSM_AAD_SIZE];
    cdsm_build_aad(aad, epoch, orig_size);
    size_t cipher_len = 0;
    unsigned char *cipher = cdsm_encrypt(comp, comp_len, &cipher_len, key, iv, aad, sizeof(aad));
    free(comp);
    if (!cipher) return NULL;
    size_t header = 32;
    unsigned char *fr = malloc(header + cipher_len);
    if (!fr) { free(cipher); return NULL; }
    unsigned char *w = fr;
    cdsm_put_le64(w, epoch); w += 8;
    cdsm_put_le32(w, orig_size); w += 4;
    cdsm_put_le32(w, (uint32_t)cipher_len); w += 4;
    memcpy(w, nonce, CDSM_NONCE_WIRE_SIZE); w += CDSM_NONCE_WIRE_SIZE;
    memcpy(w, cipher, cipher_len);
    free(cipher);
    *out_len = header + cipher_len;
    return fr;
}

static void send_inner(const unsigned char *inner, size_t inner_len,
                       uint64_t epoch, uint32_t orig_size) {
    size_t flen = 0;
    unsigned char *fr = build_frame(inner, inner_len, sess_key, epoch, orig_size, &flen);
    if (!fr) { fails++; printf("FAIL build_frame\n"); return; }
    if (send_payload(fr, flen) != 0) { fails++; printf("FAIL send_payload\n"); }
    free(fr);
}

/* Envoie un payload interne fragmenté (toutes ses trames sauf keep_last si
   > 0). */
static void send_fragmented(const unsigned char *inner, size_t inner_len,
                            uint64_t epoch, uint32_t orig_size, int dup_first,
                            int skip_last) {
    unsigned total = cdsm_frag_total_for(inner_len);
    for (unsigned i = 0; i < total; i++) {
        if (skip_last && i + 1u == total) break;
        size_t fl = 0;
        unsigned char *f = cdsm_frag_build(inner, inner_len, i, &fl);
        if (!f) { fails++; printf("FAIL frag_build\n"); return; }
        send_inner(f, fl, epoch, orig_size);
        if (dup_first && i == 0) send_inner(f, fl, epoch, orig_size);
        free(f);
    }
}

static void check_shm_equals(const unsigned char *want, size_t len, const char *label) {
    pthread_mutex_lock(&shm_mtx);
    int ok = (memcmp(shm_buf, want, len) == 0);
    pthread_mutex_unlock(&shm_mtx);
    check(ok, label);
}

int main(void) {
    cdsm_log_silent = 1;
    token = "REFRESHFRAG";
    cidr = "127.0.0.0/8";
    port = TEST_PORT;
    cdsm_global_stop = 0;

    shm_buf = calloc(1, TEST_SHM_SIZE);
    unsigned char *A = malloc(TEST_SHM_SIZE);
    unsigned char *C = malloc(TEST_SHM_SIZE);
    unsigned char *D = malloc(TEST_SHM_SIZE);
    unsigned char *E = malloc(TEST_SHM_SIZE);
    unsigned char *Z = calloc(1, TEST_SHM_SIZE);
    if (!shm_buf || !A || !C || !D || !E || !Z) { printf("FAIL alloc\n"); return 1; }

    memset(&inst, 0, sizeof(inst));
    pthread_mutex_init(&inst.lock, NULL);
    pthread_mutex_init(&shm_mtx, NULL);
    inst.shm_ptr = shm_buf;
    inst.shm_size = TEST_SHM_SIZE;
    inst.shm_mtx = &shm_mtx;
    inst.listener_fd = -1;
    inst.shm_epoch = 1;
    inst.shm_initialized = 0;

    cdsm_sessions_free();
    cdsm_sessions_store("127.0.0.1", iid, sess_key);

    pthread_t th;
    if (pthread_create(&th, NULL, update_shm, &inst) != 0) {
        printf("test_refresh_frag : pthread_create echoue\n");
        return 1;
    }

    for (size_t i = 0; i < TEST_SHM_SIZE; i++) A[i] = (unsigned char)(i * 5 + 1);
    /* C = A avec un gros bloc contigu modifié (~100 Ko) -> delta fragmenté. */
    memcpy(C, A, TEST_SHM_SIZE);
    for (size_t i = 4000; i < 104000; i++) C[i] ^= 0x3C;
    /* D et E : autres états pour les scénarios epoch. */
    memcpy(D, A, TEST_SHM_SIZE); D[1] = 0xAA; D[70000] = 0xBB;
    memcpy(E, A, TEST_SHM_SIZE); E[2] = 0xCC; E[80000] = 0xDD;

    /* 1) Plein fragmenté (3 fragments) : rien avant le dernier. */
    size_t full_inner_len = TEST_SHM_SIZE + 1u;
    unsigned char *inner = malloc(full_inner_len);
    if (!inner) { printf("FAIL alloc inner\n"); return 1; }
    inner[0] = CDSM_PAYLOAD_FULL;
    memcpy(inner + 1, A, TEST_SHM_SIZE);
    check(cdsm_frag_total_for(full_inner_len) == 3, "plein fragmente = 3 fragments");
    send_fragmented(inner, full_inner_len, 2, TEST_SHM_SIZE, 0, 1);
    usleep(150000);
    check(stat_load(&inst.stat_snapshots_recv) == 0, "fragments partiels : rien applique");
    check_shm_equals(Z, TEST_SHM_SIZE, "fragments partiels : SHM intacte");
    /* envoi du dernier fragment */
    {
        size_t fl = 0;
        unsigned char *f = cdsm_frag_build(inner, full_inner_len, 2, &fl);
        send_inner(f, fl, 2, TEST_SHM_SIZE);
        free(f);
    }
    wait_stat(&inst.stat_snapshots_recv, 1, "plein fragmente applique");
    check_shm_equals(A, TEST_SHM_SIZE, "plein fragmente : contenu A");
    check(get_epoch() == 2, "plein fragmente : epoch 2");

    /* 2) Delta fragmenté A -> C (2 fragments). */
    size_t delta_len = 0;
    unsigned char *delta = cdsm_payload_encode(C, TEST_SHM_SIZE, A, TEST_SHM_SIZE,
                                               2, (uint32_t)calculate_crc32(A, TEST_SHM_SIZE),
                                               &delta_len, NULL);
    check(delta && cdsm_payload_kind(delta, delta_len) == CDSM_PAYLOAD_DELTA,
          "delta C encode");
    check(cdsm_frag_total_for(delta_len) == 2, "delta fragmente = 2 fragments");
    send_fragmented(delta, delta_len, 3, TEST_SHM_SIZE, 0, 1);
    usleep(150000);
    check(stat_load(&inst.stat_snapshots_recv) == 1, "delta partiel : non applique");
    {
        size_t fl = 0;
        unsigned char *f = cdsm_frag_build(delta, delta_len, 1, &fl);
        send_inner(f, fl, 3, TEST_SHM_SIZE);
        free(f);
    }
    wait_stat(&inst.stat_snapshots_recv, 2, "delta fragmente applique");
    check_shm_equals(C, TEST_SHM_SIZE, "delta fragmente : contenu C");
    check(get_epoch() == 3, "delta fragmente : epoch 3");
    free(delta);

    /* 3) Fragment dupliqué (frag 0 deux fois) : se termine quand même. */
    memcpy(inner + 1, D, TEST_SHM_SIZE);
    send_fragmented(inner, full_inner_len, 4, TEST_SHM_SIZE, 1, 0);
    wait_stat(&inst.stat_snapshots_recv, 3, "plein fragmente avec doublon");
    check_shm_equals(D, TEST_SHM_SIZE, "doublon frag : contenu D");
    check(get_epoch() == 4, "doublon frag : epoch 4");

    /* 4) Nouvelle epoch du même pair : l'assemblage incomplet (epoch 5)
       est abandonné quand arrive l'epoch 6 complète. */
    send_fragmented(inner, full_inner_len, 5, TEST_SHM_SIZE, 0, 1);
    usleep(100000);
    memcpy(inner + 1, E, TEST_SHM_SIZE);
    send_fragmented(inner, full_inner_len, 6, TEST_SHM_SIZE, 0, 0);
    wait_stat(&inst.stat_snapshots_recv, 4, "nouvelle epoch remplace l'ancien assemblage");
    check_shm_equals(E, TEST_SHM_SIZE, "nouvelle epoch : contenu E");
    check(get_epoch() == 6, "nouvelle epoch : epoch 6");

    /* 5) Fragment mal formé (chiffré avec la bonne session) : rejeté. */
    {
        unsigned char badfrag[32];
        memset(badfrag, 0, sizeof(badfrag));
        badfrag[0] = CDSM_PAYLOAD_FRAGMENT;
        send_inner(badfrag, sizeof(badfrag), 7, TEST_SHM_SIZE);
        wait_stat(&inst.stat_frames_rejected, 1, "fragment mal forme rejete");
        check_shm_equals(E, TEST_SHM_SIZE, "fragment invalide : contenu inchange");
        check(get_epoch() == 6, "fragment invalide : epoch inchangee");
    }

    free(inner);
    free(A); free(C); free(D); free(E); free(Z);
    atomic_store(&inst.stop_thread, 1);
    pthread_join(th, NULL);
    check(atomic_load(&inst.listener_fd) == -1, "listener ferme a l'arret");
    free(shm_buf);
    pthread_mutex_destroy(&shm_mtx);
    pthread_mutex_destroy(&inst.lock);

    if (fails) { printf("test_refresh_frag : %d FAIL\n", fails); return 1; }
    printf("test_refresh_frag : PASS\n");
    return 0;
}
