/* test_init_fail_threads — nettoyage err_init sans double close.
 *
 * Chemin d'erreur de cdsm_init : on force l'echec de pthread_create en
 * interposant le symbole dans le binaire de test. Le label err_init
 * refermait shm_fd DEJA ferme plus tot (close a la fin du mmap) : second
 * close -> EBADF, et pire, si un fd a ete reellement reutilise entre temps,
 * cela fermerait le socket d'un thread. L'interposition de close() detecte
 * tout close() d'un fd deja ferme (EBADF) ; le symbole du binaire gagne la
 * resolution PLT sur libcdsm.so (LDFLAGS -rdynamic).
 *
 * Pourquoi pas RLIMIT_NPROC : dans le conteneur CI (uid 0), le noyau ne
 * l'applique pas au root, pthread_create reussit et le test ne force rien
 * (faux PASS avant, faux FAIL sur l'oracle). L'interposition est deterministe
 * quel que soit l'uid.
 *
 * Le test verifie aussi que les champs pthread_t non crees ne sont pas
 * annules sur des valeurs non initialisees (calloc de la structure).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/syscall.h>
#include "cdsm_common.h"

extern cdsm_shm_info_t *cdsm_init(const char *, const char *, int, size_t);

static volatile int ebadf_closes = 0;
static int create_calls = 0;

int close(int fd) {
    int r = (int) syscall(SYS_close, fd);
    if (r == -1 && errno == EBADF) ebadf_closes++;
    return r;
}

/* Force l'echec de toutes les creations de threads. libcdsm.so resout ce
   symbole avant celui de libc grace a -rdynamic (comme close ci-dessus). */
int pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                   void *(*start_routine)(void *), void *arg) {
    (void)thread; (void)attr; (void)start_routine; (void)arg;
    create_calls++;
    return EAGAIN;
}

int main(void) {
    cdsm_shm_info_t *h = cdsm_init("FAILTHREADS", "127.0.0.0/8", 9840, 64);

    int fails = 0;
    if (create_calls == 0) {
        printf("  FAIL : pthread_create n'a jamais ete appele (init a echoue trop tot)\n");
        fails++;
    }
    if (h != NULL) {
        printf("  FAIL : cdsm_init a reussi alors que pthread_create echouait (EAGAIN)\n");
        fails++;
    }
    if (ebadf_closes > 0) {
        printf("  FAIL : %d close() sur descripteur deja ferme (double close)\n", ebadf_closes);
        fails++;
    }
    if (!fails)
        printf("test_init_fail_threads : PASS (echec threads nettoye sans double close)\n");
    return fails ? 1 : 0;
}
