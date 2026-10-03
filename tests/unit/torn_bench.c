/* torn_bench.c - Banc d'essai de la fenetre de lecture dechiree (cible D-3).
 *
 * Reproduit la situation de broadcast_shm_to_cluster SANS semaphore :
 * un thread compresse 1 Mio (comme zlib le ferait) pendant qu'un autre
 * ecrit les 8 derniers octets un par un, en tenant le semaphore.
 *
 * Objectif : mesurer si une lecture non verrouillee peut observer un motif
 * melange, et avec quelle probabilite. Sert a calibrer le test S6.
 *
 *   ./torn_bench [iterations] [us_par_octet]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <semaphore.h>
#include <zlib.h>

#define PAD_SIZE (1024 * 1024)
#define PAT_N    8

typedef struct {
    unsigned char pad[PAD_SIZE];
    unsigned char pattern[PAT_N];
} region_t;

static region_t R;
static sem_t lock;
static volatile int stop_flag = 0;
static unsigned long torn = 0, reads = 0;
static int us_per_byte = 200;

/* Le "lecteur" : compresse tout le segment, comme broadcast le fait. */
static void *reader(void *arg) {
    (void)arg;
    while (!stop_flag) {
        /* compressBound peut depasser la taille d'entree : allouer la borne. */
        uLong bound = compressBound(PAD_SIZE + PAT_N);
        unsigned char *buf = malloc(bound);
        if (!buf) break;
        uLongf dlen = bound;
        /* Lecture NON verrouillee : c'est le comportement d'origine (D-3). */
        if (compress2(buf, &dlen, (const unsigned char *)&R, PAD_SIZE + PAT_N, 6) == Z_OK) {
            reads++;
            for (int i = 1; i < PAT_N; i++) {
                if (((unsigned char *)&R)[PAD_SIZE + i] != ((unsigned char *)&R)[PAD_SIZE]) {
                    torn++;
                    break;
                }
            }
        }
        free(buf);
    }
    return NULL;
}

/* L'"application" : ecrit les 8 octets du motif un par un, sous semaphore. */
static void *writer(void *arg) {
    (void)arg;
    unsigned int st = 999u;
    while (!stop_flag) {
        st = st * 1103515245u + 12345u;
        unsigned char v = (unsigned char)(st >> 16);
        sem_wait(&lock);
        for (int i = 0; i < PAT_N; i++) {
            R.pattern[i] = v;
            if (us_per_byte > 0) usleep((useconds_t)us_per_byte);
        }
        sem_post(&lock);
    }
    return NULL;
}

int main(int argc, char **argv) {
    int seconds = argc > 1 ? atoi(argv[1]) : 5;
    if (argc > 2) us_per_byte = atoi(argv[2]);

    memset(&R, 0, sizeof(R));
    unsigned int st = 12345u;
    for (size_t i = 0; i < PAD_SIZE; i++) { st = st * 1103515245u + 12345u; R.pad[i] = (unsigned char)(st >> 16); }
    memset(R.pattern, 0, PAT_N);
    sem_init(&lock, 0, 1);

    pthread_t tr, tw;
    pthread_create(&tr, NULL, reader, NULL);
    pthread_create(&tw, NULL, writer, NULL);
    sleep(seconds);
    stop_flag = 1;
    pthread_join(tr, NULL);
    pthread_join(tw, NULL);

    printf("duree=%ds us/octet=%d  lectures=%lu  dechirees=%lu  taux=%.2f%%\n",
           seconds, us_per_byte, reads, torn, reads ? 100.0 * torn / reads : 0.0);
    sem_destroy(&lock);
    return 0;
}
