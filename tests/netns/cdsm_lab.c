/* cdsm_lab.c - agent de test libcdsm, pilotable par stdin.
 *
 * Usage : cdsm_lab <cidr> <port> <label> [token]
 *
 * Payload partage (lab_shm_t) :
 *   seq   compteur d'ecritures (incrementee par write)
 *   word  valeur de donnee ecrite par l'application
 *   who   etiquette de l'ecrivain
 *
 * Commandes lues sur stdin (une par ligne) :
 *   w <word_hex> <who>   ecrit : seq++ puis word/who
 *   r                    force un rapport immediat
 *   s <ms>               dort <ms> millisecondes
 *   q                    quitte (cdsm_cleanup propre)
 *
 * L'agent observe EN CONTINU (poll 200 ms) et emet une ligne a chaque
 * changement observe (seq, word, epoch ou shm_initialized). C'est ce qui
 * permet au harnais de constater une convergence ou son absence, sans
 * polling externe ni synchronisation.
 *
 * Format de sortie (une ligne par evenement) :
 *   LAB <label> <event> seq=.. word=0x.. who=.. epoch=.. init=..
 *   events : init | w | r | rx (changement vu) | eof
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/select.h>
#include "libcdsm.h"

typedef struct {
    unsigned long long seq;
    unsigned int       word;
    char               who[32];
} lab_shm_t;

static cdsm_shm_info_t *H;
static const char *LBL;

typedef struct { lab_shm_t snap; unsigned long long epoch; int init; int valid; } obs_t;

/* Lit l'etat partage + les compteurs internes, sous verrous. */
static void observe(obs_t *o) {
    pthread_mutex_lock(&H->lock);
    o->epoch = H->shm_epoch;
    o->init  = H->shm_initialized;
    pthread_mutex_unlock(&H->lock);
    sem_wait(H->shm_sem);
    memcpy(&o->snap, H->shm_ptr, sizeof(o->snap));
    sem_post(H->shm_sem);
    o->valid = 1;
}

static void emit(const char *event, const obs_t *o) {
    printf("LAB %s %s seq=%llu word=0x%08X who=%s epoch=%llu init=%d\n",
           LBL, event, o->snap.seq, o->snap.word,
           o->snap.who[0] ? o->snap.who : "-",
           (unsigned long long)o->epoch, o->init);
    fflush(stdout);
}

static int differs(const obs_t *a, const obs_t *b) {
    return a->epoch != b->epoch || a->init != b->init ||
           a->snap.seq != b->snap.seq || a->snap.word != b->snap.word ||
           strcmp(a->snap.who, b->snap.who) != 0;
}

static void do_write(unsigned int word, const char *who) {
    lab_shm_t *m = (lab_shm_t *)H->shm_ptr;
    sem_wait(H->shm_sem);
    m->seq++;
    m->word = word;
    snprintf(m->who, sizeof(m->who), "%s", who);
    sem_post(H->shm_sem);
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s <cidr> <port> <label> [token]\n", argv[0]);
        return 2;
    }
    const char *cidr  = argv[1];
    int         port  = atoi(argv[2]);
    LBL               = argv[3];
    const char *token = (argc > 4) ? argv[4] : "CDSMTOKEN42";

    setvbuf(stdout, NULL, _IOLBF, 0);

    H = cdsm_init(token, cidr, port, sizeof(lab_shm_t));
    if (!H) {
        printf("LAB %s init_failed cidr=%s port=%d\n", LBL, cidr, port);
        fflush(stdout);
        return 1;
    }
    printf("LAB %s ready cidr=%s port=%d\n", LBL, cidr, port);
    fflush(stdout);

    obs_t prev, cur;
    observe(&cur); prev = cur; emit("init", &cur);

    char line[256];
    int  running = 1;
    while (running) {
        /* --- attente passive sur stdin, 200 ms --- */
        fd_set rf; FD_ZERO(&rf); FD_SET(STDIN_FILENO, &rf);
        struct timeval tv = { 0, 200000 };
        int sel = select(STDIN_FILENO + 1, &rf, NULL, NULL, &tv);

        if (sel > 0 && FD_ISSET(STDIN_FILENO, &rf)) {
            if (!fgets(line, sizeof(line), stdin)) { emit("eof", &cur); break; }
            switch (line[0]) {
                case 'w': {
                    unsigned int w = 0; char name[32] = "?";
                    sscanf(line + 1, "%x %31s", &w, name);
                    do_write(w, name);
                    observe(&cur); emit("w", &cur); prev = cur;
                    break;
                }
                case 'r':
                    observe(&cur); emit("r", &cur); prev = cur;
                    break;
                case 's': {
                    int ms = 0;
                    if (sscanf(line + 1, "%d", &ms) == 1 && ms > 0) {
                        int slept = 0;
                        while (slept < ms) {      /* continuer a observer pendant le sommeil */
                            usleep(100000); slept += 100;
                            observe(&cur);
                            if (differs(&prev, &cur)) { emit("rx", &cur); prev = cur; }
                        }
                    }
                    break;
                }
                case 'q': running = 0; break;
                default: break;
            }
        }
        /* --- observation continue --- */
        observe(&cur);
        if (differs(&prev, &cur)) { emit("rx", &cur); prev = cur; }
    }

    printf("LAB %s cleanup\n", LBL);
    fflush(stdout);
    cdsm_cleanup(H);
    return 0;
}