/* sessions.c — table des clés de session éphémères par pair (proto v6).
 *
 * Voir include/cdsm_sessions.h pour le modèle (courante + précédente).
 * La table est globale au processus, comme cdsm_peers : un processus ne
 * porte qu'un cluster. Accès protégés par un rwlock statique ; aucune clé
 * n'est rendue par pointeur — les appelants reçoivent une copie.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <openssl/crypto.h>
#include "cdsm_sessions.h"

typedef struct {
    int      used;
    char     ip[16];
    unsigned char iid[CDSM_IID_SIZE];
    unsigned char cur[32];
    uint64_t cur_born_ms;
    int      have_cur;
    unsigned char prev[32];
    uint64_t prev_until_ms;
    int      have_prev;
} cdsm_session_slot_t;

static cdsm_session_slot_t g_slots[CDSM_SESSION_SLOTS];
static pthread_rwlock_t g_lock = PTHREAD_RWLOCK_INITIALIZER;

static uint64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return (uint64_t)time(NULL) * 1000ULL;   /* repli grossier */
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000);
}

/* Surcharges de test : TTL et grâce en millisecondes. */
static uint64_t env_ms(const char *name, uint64_t def) {
    const char *v = getenv(name);
    if (!v || !*v) return def;
    char *end = NULL;
    unsigned long long val = strtoull(v, &end, 10);
    if (!end || *end != '\0' || val == 0) return def;
    return (uint64_t)val;
}

static cdsm_session_slot_t *find_locked(const char *ip) {
    for (int i = 0; i < CDSM_SESSION_SLOTS; i++) {
        if (g_slots[i].used && strcmp(g_slots[i].ip, ip) == 0)
            return &g_slots[i];
    }
    return NULL;
}

static void wipe_slot(cdsm_session_slot_t *s) {
    OPENSSL_cleanse(s->cur, sizeof(s->cur));
    OPENSSL_cleanse(s->prev, sizeof(s->prev));
    memset(s, 0, sizeof(*s));
}

/* Emplacement libre, sinon le plus ancien (cur_born_ms minimal). */
static cdsm_session_slot_t *alloc_locked(void) {
    cdsm_session_slot_t *oldest = &g_slots[0];
    for (int i = 0; i < CDSM_SESSION_SLOTS; i++) {
        if (!g_slots[i].used) return &g_slots[i];
        if (g_slots[i].cur_born_ms < oldest->cur_born_ms) oldest = &g_slots[i];
    }
    wipe_slot(oldest);
    return oldest;
}

void cdsm_sessions_store(const char *ip, const unsigned char iid[CDSM_IID_SIZE],
                         const unsigned char key[32]) {
    if (!ip || !ip[0] || !iid || !key) return;
    uint64_t now = now_ms();
    unsigned char k[32];
    memcpy(k, key, sizeof(k));   /* copie hors verrou */

    pthread_rwlock_wrlock(&g_lock);
    cdsm_session_slot_t *s = find_locked(ip);
    if (!s) {
        s = alloc_locked();
        s->used = 1;
        snprintf(s->ip, sizeof(s->ip), "%s", ip);
        memcpy(s->iid, iid, CDSM_IID_SIZE);
    } else if (memcmp(s->iid, iid, CDSM_IID_SIZE) != 0) {
        /* Pair redémarré : toutes ses anciennes clés sont périmées. */
        OPENSSL_cleanse(s->prev, sizeof(s->prev));
        OPENSSL_cleanse(s->cur, sizeof(s->cur));
        s->have_prev = 0;
        s->have_cur = 0;
        memcpy(s->iid, iid, CDSM_IID_SIZE);
    }

    uint64_t ttl = env_ms("CDSM_SESSION_TTL_MS", CDSM_SESSION_TTL_MS);
    if (s->have_cur && memcmp(s->cur, k, sizeof(k)) == 0) {
        s->cur_born_ms = now;            /* rafraîchissement, même clé */
    } else {
        /* Une clé expirée ne mérite pas de grâce : on ne la conserve comme
           « précédente » que si elle est encore valide (course de handshakes). */
        if (s->have_cur && now - s->cur_born_ms <= ttl) {
            memcpy(s->prev, s->cur, sizeof(s->prev));
            s->have_prev = 1;
            s->prev_until_ms = now + env_ms("CDSM_SESSION_GRACE_MS", CDSM_SESSION_GRACE_MS);
        } else {
            OPENSSL_cleanse(s->prev, sizeof(s->prev));
            s->have_prev = 0;
        }
        memcpy(s->cur, k, sizeof(s->cur));
        s->have_cur = 1;
        s->cur_born_ms = now;
    }
    pthread_rwlock_unlock(&g_lock);
    OPENSSL_cleanse(k, sizeof(k));
}

int cdsm_sessions_current(const char *ip, unsigned char key[32]) {
    if (!ip || !key) return -1;
    uint64_t ttl = env_ms("CDSM_SESSION_TTL_MS", CDSM_SESSION_TTL_MS);
    uint64_t now = now_ms();
    int found = -1;
    pthread_rwlock_rdlock(&g_lock);
    cdsm_session_slot_t *s = find_locked(ip);
    if (s && s->have_cur && now - s->cur_born_ms <= ttl) {
        memcpy(key, s->cur, 32);
        found = 0;
    }
    pthread_rwlock_unlock(&g_lock);
    return found;
}

int cdsm_sessions_candidates(const char *ip, unsigned char keys[2][32]) {
    if (!ip || !keys) return 0;
    uint64_t ttl = env_ms("CDSM_SESSION_TTL_MS", CDSM_SESSION_TTL_MS);
    uint64_t now = now_ms();
    int n = 0;
    pthread_rwlock_rdlock(&g_lock);
    cdsm_session_slot_t *s = find_locked(ip);
    if (s) {
        if (s->have_cur && now - s->cur_born_ms <= ttl) {
            memcpy(keys[n++], s->cur, 32);
        }
        if (s->have_prev && now <= s->prev_until_ms &&
            !(n == 1 && memcmp(keys[0], s->prev, 32) == 0)) {
            memcpy(keys[n++], s->prev, 32);
        }
    }
    pthread_rwlock_unlock(&g_lock);
    return n;
}

void cdsm_sessions_invalidate(const char *ip) {
    if (!ip) return;
    pthread_rwlock_wrlock(&g_lock);
    cdsm_session_slot_t *s = find_locked(ip);
    if (s) wipe_slot(s);
    pthread_rwlock_unlock(&g_lock);
}

void cdsm_sessions_free(void) {
    pthread_rwlock_wrlock(&g_lock);
    for (int i = 0; i < CDSM_SESSION_SLOTS; i++)
        if (g_slots[i].used) wipe_slot(&g_slots[i]);
    pthread_rwlock_unlock(&g_lock);
}
