/* cdsm_lab.c - agent de test libcdsm, pilotable par stdin.
 *
 * Usage : cdsm_lab <cidr> <port> <label> [token]
 *
 * Payload partage (lab_shm_t) :
 *   seq     compteur d'ecritures (incrementee par write)
 *   word    valeur de donnee ecrite par l'application
 *   who     etiquette de l'ecrivain
 *   pattern 8 octets ecarts tous a la meme valeur que `word`
 *   pad     remplissage (rendu incompressible) pour allonger la compression
 *
 * `pattern` est un detecteur de lecture dechiree (cible D-3).
 * L'ancien broadcast_shm_to_cluster compressait shm_ptr SANS sem_wait :
 * l'application ecrit pendant que zlib lit, et le pair recoit une image
 * mi-ancienne mi-nouvelle. Pour rendre le defaut observable :
 *
 *   - `pad` occupe 1 Mio et est rempli de pseudo-aleatoire : zlib doit
 *     parcourir tout le buffer (~10-20 ms), donc la lecture du segment
 *     s'etale dans le temps au lieu d'etre instantanee.
 *   - la commande `burst` ecrit les 8 octets du pattern UN PAR UN, avec une
 *     temporisation, tout en tenant le semaphore : la fenetre pendant laquelle
 *     une lecture non verrouillee peut voir un melange est de l'ordre de la
 *     milliseconde.
 *
 * Un pattern heterogene observe par un pair prouve donc la dechirure.
 *
 * Commandes lues sur stdin (une par ligne) :
 *   wpad                     remplit `pad` en pseudo-aleatoire
 *   w <word_hex> <who>       ecrit instantanement
 *   burst <n> <delay_ms> <us> <who>
 *                            ecrit n fois, pattern octet par octet, us = delai
 *                            entre octets (0 = ecriture instantanee)
 *   r                        rapport immediat
 *   t                        compteurs d'observabilite (sent/recv/rej/dec/echo)
 *   s <ms>                   dort <ms> en continuant d'observer
 *   q                        arret propre
 *
 * Format de sortie :
 *   LAB <label> <event> seq=.. word=0x.. who=.. pat=.. coherent=<0|1>
 *              torn=<n> epoch=.. init=..
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/select.h>
#include "libcdsm.h"
#include "cdsm_common.h"   /* rwlock global + macros d'accès */

#define PAT_N    8
#define PAD_SIZE (1024 * 1024)

/* `pattern` est place en FIN de structure, volontairement : zlib compresse
   sequentiellement, il parcourt les premiers octets en quelques
   microsecondes. Le motif doit etre atteint AU MOMENT ou l'application
   ecrit, donc apres les ~15 ms de compression du remplissage. */
typedef struct {
    unsigned long long seq;
    unsigned int       word;
    char               who[32];
    unsigned char      pad[PAD_SIZE];
    unsigned char      pattern[PAT_N];
} lab_shm_t;

extern int has_jeton;   /* global libcdsm, lecture indicative pour le harnais */

static cdsm_shm_info_t *H;
static const char *LBL;
static unsigned long torn_count = 0;

typedef struct { lab_shm_t snap; unsigned long long epoch; int init; int coherent; } obs_t;

/* Remplissage pseudo-aleatoire lisible : le but est que zlib ne trouve pas
   de motif repetitif, pas d'avoir de la securite. */
static void fill_pad(void) {
    unsigned char *pad = ((lab_shm_t *)H->shm_ptr)->pad;
    unsigned int st = 12345u;
    cdsm_shm_lock(H);
    for (size_t i = 0; i < PAD_SIZE; i++) {
        st = st * 1103515245u + 12345u;
        pad[i] = (unsigned char)(st >> 16);
    }
    cdsm_shm_unlock(H);
}

static void observe(obs_t *o) {
    pthread_mutex_lock(&H->lock);
    o->epoch = H->shm_epoch;
    o->init  = H->shm_initialized;
    pthread_mutex_unlock(&H->lock);
    cdsm_shm_lock(H);
    memcpy(&o->snap, H->shm_ptr, sizeof(o->snap));
    cdsm_shm_unlock(H);

    o->coherent = 1;
    for (int i = 1; i < PAT_N; i++) {
        if (o->snap.pattern[i] != o->snap.pattern[0]) { o->coherent = 0; break; }
    }
    if (!o->coherent) torn_count++;
}

static void pat_hex(const unsigned char *p, char *out, size_t n) {
    out[0] = '\0';
    for (int i = 0; i < PAT_N && (size_t)(i * 2 + 3) < n; i++)
        snprintf(out + i * 2, 3, "%02x", p[i]);
}

static void emit(const char *event, const obs_t *o) {
    char pat[PAT_N * 2 + 1];
    pat_hex(o->snap.pattern, pat, sizeof(pat));
    printf("LAB %s %s seq=%llu word=0x%08X who=%s pat=%s coherent=%d torn=%lu epoch=%llu init=%d\n",
           LBL, event, o->snap.seq, o->snap.word,
           o->snap.who[0] ? o->snap.who : "-",
           pat, o->coherent, torn_count,
           (unsigned long long)o->epoch, o->init);
    fflush(stdout);
}

static int differs(const obs_t *a, const obs_t *b) {
    return a->epoch != b->epoch || a->init != b->init || a->coherent != b->coherent ||
           a->snap.seq != b->snap.seq || a->snap.word != b->snap.word ||
           memcmp(a->snap.pattern, b->snap.pattern, PAT_N) != 0 ||
           strcmp(a->snap.who, b->snap.who) != 0;
}

/* Ecriture. slow_us > 0 : les octets du pattern sont ecrits un par un avec
   `slow_us` microsecondes d'ecart, verrou tenu. Une lecture concurrente non
   verrouillee voit alors un pattern melange. */
static void do_write(unsigned int word, const char *who, int slow_us) {
    lab_shm_t *m = (lab_shm_t *)H->shm_ptr;
    unsigned char v = (unsigned char)(word & 0xFF);
    cdsm_shm_lock(H);
    m->seq++;
    m->word = word;
    snprintf(m->who, sizeof(m->who), "%s", who);
    if (slow_us <= 0) {
        for (int i = 0; i < PAT_N; i++) m->pattern[i] = v;
    } else {
        for (int i = 0; i < PAT_N; i++) { m->pattern[i] = v; usleep((useconds_t)slow_us); }
    }
    cdsm_shm_unlock(H);
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s <cidr> <port> <label> [token] [shm_extra]\n", argv[0]);
        fprintf(stderr, "  shm_extra : octets SUPPLEMENTAIRES dans le segment (S8, D-14)\n");
        return 2;
    }
    const char *cidr  = argv[1];
    int         port  = atoi(argv[2]);
    LBL               = argv[3];
    const char *token = (argc > 4) ? argv[4] : "CDSMTOKEN42";
    /* S8 (D-14) : segment volontairement plus grand que lab_shm_t. Seule une
       taille SUPERIEURE est supportee — le lab ecrit ses champs normalement,
       les octets supplementaires ne servent qu'a desaligner la taille vue par
       les pairs. */
    size_t shm_extra = (argc > 5) ? (size_t)atoi(argv[5]) : 0;

    setvbuf(stdout, NULL, _IOLBF, 0);

    H = cdsm_init(token, cidr, port, sizeof(lab_shm_t) + shm_extra);
    if (!H) {
        printf("LAB %s init_failed cidr=%s port=%d\n", LBL, cidr, port);
        fflush(stdout);
        return 1;
    }
    printf("LAB %s ready cidr=%s port=%d shm=%zu\n", LBL, cidr, port, sizeof(lab_shm_t) + shm_extra);
    fflush(stdout);

    fill_pad();

    obs_t prev, cur;
    observe(&cur); prev = cur; emit("init", &cur);

    char line[256];
    char *args;
    int  running = 1;
    while (running) {
        fd_set rf; FD_ZERO(&rf); FD_SET(STDIN_FILENO, &rf);
        struct timeval tv = { 0, 200000 };
        int sel = select(STDIN_FILENO + 1, &rf, NULL, NULL, &tv);

        if (sel > 0 && FD_ISSET(STDIN_FILENO, &rf)) {
            if (!fgets(line, sizeof(line), stdin)) { emit("eof", &cur); break; }
            args = line + strcspn(line, " \t");
            switch (line[0]) {
                case 'w': {
                    /* 'w' = 'wpad' ou 'w <word> <who>' */
                    if (line[1] == 'p') { fill_pad(); break; }
                    unsigned int w = 0; char name[32] = "?";
                    sscanf(args, "%x %31s", &w, name);
                    do_write(w, name, 0);
                    observe(&cur); emit("w", &cur); prev = cur;
                    break;
                }
                case 'b': {
                    int n = 10, delay = 50, slow = 0; char name[32] = "burst";
                    if (sscanf(args, "%d %d %d %31s", &n, &delay, &slow, name) >= 1) {
                        for (int k = 0; k < n; k++) {
                            do_write((unsigned int)(0x10 + k), name, slow);
                            observe(&cur);
                            if (differs(&prev, &cur)) {
                                emit(cur.coherent ? "w" : "torn", &cur);
                                prev = cur;
                            }
                            if (delay > 0) usleep((useconds_t)delay * 1000);
                        }
                    }
                    break;
                }
                case 'r':
                    observe(&cur); emit("r", &cur); prev = cur;
                    break;
                case 't': {
                    /* has_jeton est protégé par le rwlock global : lecture
                       sous rdlock, pas en extern nu (TSan). */
                    CDSM_GLOBALS_RDLOCK();
                    int token_holder = has_jeton;
                    CDSM_GLOBALS_RDUNLOCK();
                    printf("LAB %s stats sent=%lu recv=%lu rej=%lu dec=%lu echo=%lu token=%d\n",
                           LBL, H->stat_snapshots_sent, H->stat_snapshots_recv,
                           H->stat_frames_rejected, H->stat_decrypt_fail,
                           H->stat_echo_skipped, token_holder);
                    fflush(stdout);
                    break;
                }
                case 's': {
                    int ms = 0;
                    if (sscanf(args, "%d", &ms) == 1 && ms > 0) {
                        int slept = 0;
                        while (slept < ms) {
                            usleep(100000); slept += 100;
                            observe(&cur);
                            if (differs(&prev, &cur)) {
                                emit(cur.coherent ? "rx" : "torn", &cur);
                                prev = cur;
                            }
                        }
                    }
                    break;
                }
                case 'q': running = 0; break;
                default: break;
            }
        }
        observe(&cur);
        if (differs(&prev, &cur)) {
            emit(cur.coherent ? "rx" : "torn", &cur);
            prev = cur;
        }
    }

    printf("LAB %s cleanup torn_total=%lu\n", LBL, torn_count);
    fflush(stdout);
    cdsm_cleanup(H);
    return 0;
}
