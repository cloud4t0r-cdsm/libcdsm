/* cdsm_view.c — Moniteur live (lecture seule) du contenu de la DSM.
 *
 * Usage : ./cdsm_view <cidr> <port>
 * Exemple : ./cdsm_view 192.168.0.0/24 9050
 *
 * Rejoint le cluster comme n'importe quel noeud (il reçoit les snapshots),
 * mais n'écrit jamais. Affiche le contenu rafraîchi ~3 fois/seconde.
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include "cdsm_test_shared.h"

static volatile int running = 1;
static void on_sigint(int s) { (void)s; running = 0; }

int main(int argc, char *argv[]) {
    if (argc != 3) {
        printf("Usage: %s <cidr> <port>\n", argv[0]);
        return 1;
    }
    const char *cidr = argv[1];
    int port = atoi(argv[2]);

    signal(SIGINT, on_sigint);

    printf("[view] Initialisation (cidr=%s port=%d, token=%s)...\n", cidr, port, CDSM_TEST_TOKEN);
    cdsm_shm_info_t *h = cdsm_init(CDSM_TEST_TOKEN, cidr, port, sizeof(cdsm_test_shm_t));
    if (!h) {
        fprintf(stderr, "[view] cdsm_init a échoué\n");
        return 1;
    }
    cdsm_test_shm_t *m = (cdsm_test_shm_t *)h->shm_ptr;

    cdsm_test_shm_t snap;
    while (running) {
        cdsm_test_lock(h);
        memcpy(&snap, m, sizeof(snap));
        cdsm_test_unlock(h);

        /* Effacer l'écran + repositionner le curseur en haut */
        printf("\033[2J\033[H");
        printf("=== CDSM live viewer ===  cidr=%s port=%d\n\n", cidr, port);
        printf("  version globale : %llu\n", (unsigned long long)snap.version);
        printf("  dernier writer  : %d\n", snap.last_writer);
        printf("  message         : \"%s\"\n", snap.message);
        printf("\n  compteurs par writer :\n");
        int any = 0;
        for (int i = 0; i < CDSM_TEST_SLOTS; i++) {
            if (snap.slot[i] != 0) {
                printf("    writer %d : %d\n", i, snap.slot[i]);
                any = 1;
            }
        }
        if (!any) printf("    (aucune écriture reçue pour l'instant)\n");
        printf("\n(Ctrl-C pour quitter)\n");
        fflush(stdout);

        usleep(300000); /* 300 ms */
    }

    printf("\n[view] Arrêt...\n");
    cdsm_cleanup(h);
    return 0;
}
