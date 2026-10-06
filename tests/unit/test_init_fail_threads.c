/* test_init_fail_threads — nettoyage err_init sans double close.
 *
 * Chemin d'erreur de cdsm_init : on force l'echec de pthread_create via
 * RLIMIT_NPROC. Le label err_init refermait shm_fd DEJA ferme plus tot
 * (close a la fin du mmap) : second close -> EBADF, et pire, si un fd a
 * ete reellement reutilise entre temps, cela fermerait le socket d'un
 * thread. L'interposition de close() detecte tout close() d'un fd
 * deja ferme (EBADF) ; le symbole du binaire gagne la resolution PLT
 * sur libcdsm.so.
 *
 * Le test verifie aussi que les champs pthread_t non crees ne sont pas
 * annules avec des valeurs non initialisees (calloc de la structure).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include "cdsm_common.h"

extern cdsm_shm_info_t *cdsm_init(const char *, const char *, int, size_t);

static volatile int ebadf_closes = 0;

int close(int fd) {
    int r = (int) syscall(SYS_close, fd);
    if (r == -1 && errno == EBADF) ebadf_closes++;
    return r;
}

int main(void) {
    struct rlimit rl = { .rlim_cur = 1, .rlim_max = 1 };
    if (setrlimit(RLIMIT_NPROC, &rl) != 0) {
        printf("test_init_fail_threads : setrlimit(RLIMIT_NPROC) impossible, skip\n");
        return 0;
    }

    cdsm_shm_info_t *h = cdsm_init("FAILTHREADS", "127.0.0.0/8", 9840, 64);

    struct rlimit inf = { .rlim_cur = RLIM_INFINITY, .rlim_max = RLIM_INFINITY };
    setrlimit(RLIMIT_NPROC, &inf);

    int fails = 0;
    if (h != NULL) {
        printf("  FAIL : cdsm_init a reussi alors que pthread_create etait impossible\n");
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
