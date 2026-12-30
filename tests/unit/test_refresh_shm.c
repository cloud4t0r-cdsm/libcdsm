/* test_refresh_shm.c — couverture du thread de réception update_shm() (proto v8).
 *
 * Lance update_shm() sur une SHM factice (mutex normal, buffer de 256 o, port
 * local dédié) et lui envoie des trames via TCP loopback :
 *  - snapshot plein accepté (mode memcpy) : contenu, epoch, CRC distant ;
 *  - delta accepté (base_crc = CRC courant) puis delta rejeté (mauvaise base) ;
 *  - snapshot obsolète ignoré ; payloads internes invalides (kind inconnu,
 *    delta tronqué, plein de mauvaise taille) ;
 *  - rejets structurels avant déchiffrement : trame trop courte, taille de
 *    corps incohérente, corps < tag, orig_size != shm_size (D-14) ;
 *  - aucune session, échec de déchiffrement (mauvaise clé) ;
 *  - mode merge : fusion acceptée, rejetée, delta ignoré ;
 *  - verrou SHM indisponible, branches epoch == et epoch < non initialisé ;
 *  - trame transport invalide (garbage) puis arrêt propre du thread.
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

#define TEST_SHM_SIZE 256
#define TEST_PORT     9855

static cdsm_shm_info_t inst;
static unsigned char shm_buf[TEST_SHM_SIZE];
static pthread_mutex_t shm_mtx;
static int fails = 0;

static const unsigned char sess_key[32] = {
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
    0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f
};
static const unsigned char iid[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };

static void check(int cond, const char *label) {
    if (!cond) { printf("FAIL %s\n", label); fails++; }
}

static unsigned long stat_load(unsigned long *p) {
    return __atomic_load_n(p, __ATOMIC_RELAXED);
}

static int wait_stat(unsigned long *p, unsigned long want, const char *label) {
    for (int i = 0; i < 300; i++) {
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

static int get_initialized(void) {
    pthread_mutex_lock(&inst.lock);
    int v = inst.shm_initialized;
    pthread_mutex_unlock(&inst.lock);
    return v;
}

static int get_remote_valid(void) {
    pthread_mutex_lock(&inst.lock);
    int v = inst.remote_crc_valid;
    pthread_mutex_unlock(&inst.lock);
    return v;
}

static void check_shm_equals(const unsigned char *want, const char *label) {
    pthread_mutex_lock(&shm_mtx);
    int ok = (memcmp(shm_buf, want, TEST_SHM_SIZE) == 0);
    pthread_mutex_unlock(&shm_mtx);
    check(ok, label);
}

/* Envoie un bloc transport (cdsm_send_block) dès que le listener accepte. */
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

/* Ouvre une connexion et écrit des octets bruts (trame transport invalide). */
static int send_garbage(void) {
    for (int attempt = 0; attempt < 100; attempt++) {
        connection_info_t ci;
        memset(&ci, 0, sizeof(ci));
        if (establish_connection(&ci, "127.0.0.1", TEST_PORT) == 0) {
            (void)send(ci.sockfd, "xx", 2, MSG_NOSIGNAL);
            close(ci.sockfd);
            return 0;
        }
        usleep(50000);
    }
    return -1;
}

/* Construit une trame snapshot chiffrée (header externe + ciphertext). */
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
    size_t header = sizeof(uint64_t) + sizeof(uint32_t) + sizeof(uint32_t) + CDSM_NONCE_WIRE_SIZE;
    unsigned char *fr = malloc(header + cipher_len);
    if (!fr) { free(cipher); return NULL; }
    unsigned char *w = fr;
    cdsm_put_le64(w, epoch); w += sizeof(uint64_t);
    cdsm_put_le32(w, orig_size); w += sizeof(uint32_t);
    cdsm_put_le32(w, (uint32_t)cipher_len); w += sizeof(uint32_t);
    memcpy(w, nonce, CDSM_NONCE_WIRE_SIZE); w += CDSM_NONCE_WIRE_SIZE;
    memcpy(w, cipher, cipher_len);
    free(cipher);
    *out_len = header + cipher_len;
    return fr;
}

/* Envoie un payload interne chiffré. */
static void send_inner(const unsigned char *inner, size_t inner_len,
                       const unsigned char *sess, uint64_t epoch,
                       uint32_t orig_size) {
    size_t flen = 0;
    unsigned char *fr = build_frame(inner, inner_len, sess, epoch, orig_size, &flen);
    if (!fr) { fails++; printf("FAIL build_frame\n"); return; }
    if (send_payload(fr, flen) != 0) { fails++; printf("FAIL send_payload\n"); }
    free(fr);
}

static unsigned char *make_full(const unsigned char *data, size_t size, size_t *out_len) {
    unsigned char *p = malloc(size + 1);
    if (!p) return NULL;
    p[0] = CDSM_PAYLOAD_FULL;
    memcpy(p + 1, data, size);
    *out_len = size + 1;
    return p;
}

static void fill_pattern(unsigned char *buf, unsigned char seed) {
    for (size_t i = 0; i < TEST_SHM_SIZE; i++) buf[i] = (unsigned char)(seed + i);
}

/* ---- callbacks merge ---- */
static int merge_calls = 0;
static size_t merge_last_len = 0;
static int merge_reject = 0;

static int fake_merge(void *ctx, const unsigned char *remote, size_t remote_len) {
    (void)ctx;
    merge_calls++;
    merge_last_len = remote_len;
    if (merge_reject) return -1;
    memcpy(shm_buf, remote, TEST_SHM_SIZE);
    return 1;
}

int main(void) {
    cdsm_log_silent = 1;
    token = "REFRESHTEST";
    cidr = "127.0.0.0/8";
    port = TEST_PORT;
    cdsm_global_stop = 0;

    memset(&inst, 0, sizeof(inst));
    memset(shm_buf, 0, sizeof(shm_buf));
    pthread_mutex_init(&inst.lock, NULL);
    pthread_mutex_init(&shm_mtx, NULL);
    inst.shm_ptr = shm_buf;
    inst.shm_size = TEST_SHM_SIZE;
    inst.shm_mtx = &shm_mtx;
    inst.listener_fd = -1;
    inst.shm_epoch = 10;
    inst.shm_initialized = 0;

    cdsm_sessions_free();
    cdsm_sessions_store("127.0.0.1", iid, sess_key);

    pthread_t th;
    if (pthread_create(&th, NULL, update_shm, &inst) != 0) {
        printf("test_refresh_shm : pthread_create echoue\n");
        return 1;
    }

    unsigned char patA[TEST_SHM_SIZE], patB[TEST_SHM_SIZE];
    unsigned char tmp[TEST_SHM_SIZE + 16];
    fill_pattern(patA, 0x11);
    memcpy(patB, patA, sizeof(patB));
    patB[3] ^= 0xFF; patB[4] ^= 0x0F; patB[120] ^= 0x55;

    /* 1) Plein accepté (memcpy), epoch 11. */
    size_t ilen = 0;
    unsigned char *inner = make_full(patA, sizeof(patA), &ilen);
    send_inner(inner, ilen, sess_key, 11, TEST_SHM_SIZE);
    free(inner);
    wait_stat(&inst.stat_snapshots_recv, 1, "plein accepte");
    check_shm_equals(patA, "plein : contenu applique");
    check(get_epoch() == 11, "plein : epoch adoptee");
    check(get_initialized() == 1, "plein : shm_initialized");
    check(get_remote_valid() == 1, "plein : remote_crc_valide");

    /* 2) Delta accepté : base = crc(patA), epoch 12. */
    uint32_t base_crc = (uint32_t)calculate_crc32(patA, sizeof(patA));
    unsigned char *delta = cdsm_payload_encode(patB, sizeof(patB), patA, sizeof(patA),
                                               11, base_crc, &ilen, NULL);
    check(delta != NULL && delta[0] == CDSM_PAYLOAD_DELTA, "delta encode");
    send_inner(delta, ilen, sess_key, 12, TEST_SHM_SIZE);
    free(delta);
    wait_stat(&inst.stat_delta_recv, 1, "delta accepte");
    check_shm_equals(patB, "delta : contenu applique");
    check(get_epoch() == 12, "delta : epoch adoptee");

    /* 3) Delta avec mauvaise base_crc -> rejeté, état inchangé. */
    unsigned char patC[TEST_SHM_SIZE];
    memcpy(patC, patB, sizeof(patC));
    patC[7] ^= 0xAA;
    unsigned char fake_base[TEST_SHM_SIZE];
    memset(fake_base, 0x77, sizeof(fake_base));
    delta = cdsm_payload_encode(patC, sizeof(patC), patB, sizeof(patB),
                                12, (uint32_t)calculate_crc32(fake_base, sizeof(fake_base)),
                                &ilen, NULL);
    send_inner(delta, ilen, sess_key, 13, TEST_SHM_SIZE);
    free(delta);
    wait_stat(&inst.stat_frames_rejected, 1, "delta mauvaise base rejete");
    check_shm_equals(patB, "delta rejete : contenu inchange");
    check(get_epoch() == 12, "delta rejete : epoch inchangee");

    /* 4) Snapshot plein obsolète (epoch 11) ignoré. */
    inner = make_full(patA, sizeof(patA), &ilen);
    send_inner(inner, ilen, sess_key, 11, TEST_SHM_SIZE);
    free(inner);

    /* 5) Trame trop courte (<= min_header) : rejete (synchronise le point 4). */
    memset(tmp, 0, 10);
    send_payload(tmp, 10);
    wait_stat(&inst.stat_frames_rejected, 2, "trame trop courte rejetee");
    check_shm_equals(patB, "snapshot obsolete ignore");
    check(get_epoch() == 12, "snapshot obsolete : epoch inchangee");

    /* 6) D-14 : orig_size != shm_size -> rejet avant session. */
    unsigned char big[TEST_SHM_SIZE + 8];
    memset(big, 0x33, sizeof(big));
    unsigned char *big_inner = make_full(big, sizeof(big), &ilen);
    send_inner(big_inner, ilen, sess_key, 14, (uint32_t)(TEST_SHM_SIZE + 8));
    free(big_inner);
    wait_stat(&inst.stat_frames_rejected, 3, "D-14 taille SHM");

    /* 7) Corps incohérent : remaining != cipher_size. */
    {
        unsigned char raw[64];
        unsigned char *w = raw;
        cdsm_put_le64(w, 14); w += 8;
        cdsm_put_le32(w, TEST_SHM_SIZE); w += 4;
        cdsm_put_le32(w, 999); w += 4;
        memset(w, 0, CDSM_NONCE_WIRE_SIZE); w += CDSM_NONCE_WIRE_SIZE;
        memset(w, 0x44, 10); w += 10;
        send_payload(raw, (size_t)(w - raw));
    }
    wait_stat(&inst.stat_frames_rejected, 4, "corps incoherent");

    /* 8) Corps plus court que le tag GCM. */
    {
        unsigned char raw[64];
        unsigned char *w = raw;
        cdsm_put_le64(w, 14); w += 8;
        cdsm_put_le32(w, TEST_SHM_SIZE); w += 4;
        cdsm_put_le32(w, 4); w += 4;
        memset(w, 0, CDSM_NONCE_WIRE_SIZE); w += CDSM_NONCE_WIRE_SIZE;
        memset(w, 0x44, 4); w += 4;
        send_payload(raw, (size_t)(w - raw));
    }
    wait_stat(&inst.stat_frames_rejected, 5, "corps < tag GCM");

    /* 9) Aucune session pour l'IP source. */
    cdsm_sessions_free();
    inner = make_full(patC, sizeof(patC), &ilen);
    send_inner(inner, ilen, sess_key, 15, TEST_SHM_SIZE);
    free(inner);
    wait_stat(&inst.stat_frames_no_session, 1, "aucune session");
    check(get_epoch() == 12, "sans session : epoch inchangee");

    /* 10) Mauvaise cle de session (dechiffrement impossible). */
    unsigned char other_key[32];
    for (int i = 0; i < 32; i++) other_key[i] = (unsigned char)(0x80 + i);
    cdsm_sessions_store("127.0.0.1", iid, other_key);
    inner = make_full(patC, sizeof(patC), &ilen);
    send_inner(inner, ilen, sess_key, 16, TEST_SHM_SIZE);
    free(inner);
    wait_stat(&inst.stat_decrypt_fail, 1, "dechiffrement impossible");
    cdsm_sessions_store("127.0.0.1", iid, sess_key);

    /* 11) Payload interne invalide : kind inconnu. */
    unsigned char bad_inner[32];
    memset(bad_inner, 0, sizeof(bad_inner));
    bad_inner[0] = 9;
    send_inner(bad_inner, sizeof(bad_inner), sess_key, 17, TEST_SHM_SIZE);
    wait_stat(&inst.stat_frames_rejected, 6, "kind inconnu");

    /* 12) Delta tronqué. */
    memset(bad_inner, 0, sizeof(bad_inner));
    bad_inner[0] = CDSM_PAYLOAD_DELTA;
    send_inner(bad_inner, 5, sess_key, 18, TEST_SHM_SIZE);
    wait_stat(&inst.stat_frames_rejected, 7, "delta tronque");

    /* 13) Plein de mauvaise longueur (kind + shm_size - 1 octets). */
    unsigned char short_full[TEST_SHM_SIZE];
    short_full[0] = CDSM_PAYLOAD_FULL;
    memset(short_full + 1, 0x22, sizeof(short_full) - 1);
    send_inner(short_full, sizeof(short_full), sess_key, 19, TEST_SHM_SIZE);
    wait_stat(&inst.stat_frames_rejected, 8, "plein mauvaise longueur");
    check_shm_equals(patB, "rejets : contenu inchange");

    /* 14) Mode merge : plein accepté, appel callback avec shm_size octets. */
    pthread_mutex_lock(&inst.lock);
    inst.merge_fn = fake_merge;
    inst.merge_ctx = NULL;
    pthread_mutex_unlock(&inst.lock);
    pthread_mutex_lock(&shm_mtx);
    merge_calls = 0;
    merge_reject = 0;
    pthread_mutex_unlock(&shm_mtx);
    inner = make_full(patC, sizeof(patC), &ilen);
    send_inner(inner, ilen, sess_key, 20, TEST_SHM_SIZE);
    free(inner);
    wait_stat(&inst.stat_snapshots_recv, 3, "merge accepte");
    pthread_mutex_lock(&shm_mtx);
    int mc = merge_calls;
    size_t ml = merge_last_len;
    pthread_mutex_unlock(&shm_mtx);
    check(mc == 1 && ml == TEST_SHM_SIZE, "merge : callback appele");
    check_shm_equals(patC, "merge : contenu fusionne");
    check(get_epoch() == 20, "merge : epoch adoptee");
    check(get_remote_valid() == 0, "merge : remote_crc non marque");

    /* 15) Mode merge : rejet du callback. */
    pthread_mutex_lock(&shm_mtx);
    merge_reject = 1;
    pthread_mutex_unlock(&shm_mtx);
    inner = make_full(patB, sizeof(patB), &ilen);
    send_inner(inner, ilen, sess_key, 21, TEST_SHM_SIZE);
    free(inner);
    wait_stat(&inst.stat_frames_rejected, 9, "merge rejete");
    check_shm_equals(patC, "merge rejete : contenu inchange");
    check(get_epoch() == 20, "merge rejete : epoch inchangee");

    /* 16) Mode merge : un delta est ignore (jamais applique). */
    delta = cdsm_payload_encode(patB, sizeof(patB), patC, sizeof(patC),
                                20, (uint32_t)calculate_crc32(patC, sizeof(patC)), &ilen, NULL);
    send_inner(delta, ilen, sess_key, 22, TEST_SHM_SIZE);
    free(delta);
    pthread_mutex_lock(&shm_mtx);
    merge_reject = 0;
    pthread_mutex_unlock(&shm_mtx);
    inner = make_full(patB, sizeof(patB), &ilen);
    send_inner(inner, ilen, sess_key, 23, TEST_SHM_SIZE);
    free(inner);
    wait_stat(&inst.stat_snapshots_recv, 4, "sync apres delta ignore");
    check_shm_equals(patB, "merge : delta ignore puis plein accepte (contenu)");
    check(get_epoch() == 23, "merge : delta ignore puis plein accepte (epoch)");

    /* Retour mode SHM simple. */
    pthread_mutex_lock(&inst.lock);
    inst.merge_fn = NULL;
    inst.merge_ctx = NULL;
    pthread_mutex_unlock(&inst.lock);

    /* 17) Verrou SHM indisponible : snapshot NON applique (epoch adoptee). */
    inner = make_full(patA, sizeof(patA), &ilen);
    unsigned char *fr = NULL;
    size_t flen = 0;
    fr = build_frame(inner, ilen, sess_key, 30, TEST_SHM_SIZE, &flen);
    free(inner);
    /* Le pointeur shm_mtx est modifie thread arrete (join) pour rester
       propre a TSan ; on relance update_shm pour le scenario. */
    atomic_store(&inst.stop_thread, 1);
    pthread_join(th, NULL);
    inst.shm_mtx = NULL;
    atomic_store(&inst.stop_thread, 0);
    if (pthread_create(&th, NULL, update_shm, &inst) != 0) {
        printf("FAIL pthread_create (verrou indisponible)\n");
        return 1;
    }
    send_payload(fr, flen);
    free(fr);
    usleep(200000); /* laisser le thread traiter (aucun compteur incremente) */
    atomic_store(&inst.stop_thread, 1);
    pthread_join(th, NULL);
    inst.shm_mtx = &shm_mtx;
    atomic_store(&inst.stop_thread, 0);
    if (pthread_create(&th, NULL, update_shm, &inst) != 0) {
        printf("FAIL pthread_create (reprise)\n");
        return 1;
    }
    /* Synchronisation par une trame rejetee structurellement. */
    memset(tmp, 0, 10);
    send_payload(tmp, 10);
    wait_stat(&inst.stat_frames_rejected, 10, "sync apres verrou indisponible");
    check_shm_equals(patB, "verrou indisponible : non applique");
    check(get_epoch() == 30, "verrou indisponible : epoch adoptee (residu assume)");

    /* 18) Epoch egale acceptee si non initialise. */
    pthread_mutex_lock(&inst.lock);
    inst.shm_initialized = 0;
    pthread_mutex_unlock(&inst.lock);
    inner = make_full(patC, sizeof(patC), &ilen);
    send_inner(inner, ilen, sess_key, 30, TEST_SHM_SIZE);
    free(inner);
    wait_stat(&inst.stat_snapshots_recv, 5, "epoch egale non initialise");
    check_shm_equals(patC, "epoch egale : contenu applique");

    /* 19) Epoch inferieure acceptee si non initialise (adopte l'epoch). */
    pthread_mutex_lock(&inst.lock);
    inst.shm_initialized = 0;
    inst.shm_epoch = 100;
    pthread_mutex_unlock(&inst.lock);
    inner = make_full(patA, sizeof(patA), &ilen);
    send_inner(inner, ilen, sess_key, 90, TEST_SHM_SIZE);
    free(inner);
    wait_stat(&inst.stat_snapshots_recv, 6, "epoch inferieure non initialise");
    check_shm_equals(patA, "epoch inferieure : contenu applique");
    check(get_epoch() == 90, "epoch inferieure : epoch adoptee");

    /* 20) Trame transport invalide (garbage). */
    send_garbage();
    wait_stat(&inst.stat_frames_rejected, 11, "trame transport invalide");

    /* Arrêt propre : select timeout <= 1 s, close_listener remet fd a -1. */
    atomic_store(&inst.stop_thread, 1);
    pthread_join(th, NULL);
    check(atomic_load(&inst.listener_fd) == -1, "listener ferme a l'arret");

    pthread_mutex_destroy(&shm_mtx);
    pthread_mutex_destroy(&inst.lock);

    if (fails) { printf("test_refresh_shm : %d FAIL\n", fails); return 1; }
    printf("test_refresh_shm : PASS\n");
    return 0;
}
