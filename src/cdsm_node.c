/* cdsm_node.c — Client de test read/write pour la DSM.
 *
 * Usage :
 *   ./cdsm_node <cidr> <port> <writer_id> [auto <n> <delay_ms>]
 *
 * Exemples :
 *   ./cdsm_node 192.168.0.0/24 9050 1            (mode interactif, writer id=1)
 *   ./cdsm_node 192.168.0.0/24 9050 2 auto 20 500 (20 écritures, une toutes les 500 ms)
 *
 * Lancer une instance par machine avec un writer_id distinct (1, 2, 3, ...).
 *
 * Mode interactif (lire une touche puis Entrée) :
 *   w  -> écrire (incrémente mon slot, met à jour version + message)
 *   r  -> lire l'état courant
 *   q  -> quitter
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include "cdsm_test_shared.h"

static volatile int running = 1;
static void on_sigint(int s) { (void)s; running = 0; }

static void node_write(cdsm_shm_info_t *h, int id, const char *msg) {
    cdsm_test_shm_t *m = (cdsm_test_shm_t *)h->shm_ptr;
    cdsm_test_lock(h);
    m->version++;
    if (id >= 0 && id < CDSM_TEST_SLOTS) m->slot[id]++;
    m->last_writer = id;
    if (msg) {
        strncpy(m->message, msg, CDSM_TEST_MSGLEN - 1);
        m->message[CDSM_TEST_MSGLEN - 1] = '\0';
    }
    cdsm_test_unlock(h);
}

static void node_read(cdsm_shm_info_t *h, int id) {
    cdsm_test_shm_t snap;
    cdsm_test_shm_t *m = (cdsm_test_shm_t *)h->shm_ptr;
    cdsm_test_lock(h);
    memcpy(&snap, m, sizeof(snap));
    cdsm_test_unlock(h);
    int myslot = (id >= 0 && id < CDSM_TEST_SLOTS) ? snap.slot[id] : -1;
    printf("[node %d][read] version=%llu last_writer=%d mon_slot=%d message=\"%s\"\n",
           id, (unsigned long long)snap.version, snap.last_writer, myslot, snap.message);
    fflush(stdout);
}

int main(int argc, char *argv[]) {
    if (argc < 4) {
        printf("Usage: %s <cidr> <port> <writer_id> [auto <n> <delay_ms>]\n", argv[0]);
        printf("  interactif: w=write  r=read  q=quit\n");
        return 1;
    }
    const char *cidr = argv[1];
    int port = atoi(argv[2]);
    int id = atoi(argv[3]);
    if (id < 0 || id >= CDSM_TEST_SLOTS) {
        fprintf(stderr, "writer_id doit être dans [0, %d]\n", CDSM_TEST_SLOTS - 1);
        return 1;
    }

    signal(SIGINT, on_sigint);

    printf("[node %d] Initialisation (cidr=%s port=%d, token=%s)...\n", id, cidr, port, CDSM_TEST_TOKEN);
    cdsm_shm_info_t *h = cdsm_init(CDSM_TEST_TOKEN, cidr, port, sizeof(cdsm_test_shm_t));
    if (!h) {
        fprintf(stderr, "[node %d] cdsm_init a échoué\n", id);
        return 1;
    }
    printf("[node %d] Prêt.\n", id);

    if (argc >= 5 && strcmp(argv[4], "auto") == 0) {
        int n     = (argc >= 6) ? atoi(argv[5]) : 10;
        int delay = (argc >= 7) ? atoi(argv[6]) : 1000;
        printf("[node %d] Mode auto : %d écritures, délai %d ms.\n", id, n, delay);
        for (int k = 0; k < n && running; k++) {
            char msg[CDSM_TEST_MSGLEN];
            snprintf(msg, sizeof(msg), "node %d update #%d", id, k + 1);
            node_write(h, id, msg);
            node_read(h, id);
            usleep((useconds_t)delay * 1000);
        }
    } else {
        printf("[node %d] Commandes : [w]rite  [r]ead  [q]uit\n", id);
        int c;
        while (running && (c = getchar()) != EOF) {
            if (c == 'w') {
                char msg[CDSM_TEST_MSGLEN];
                snprintf(msg, sizeof(msg), "node %d says hello", id);
                node_write(h, id, msg);
                printf("[node %d] écrit (slot incrémenté).\n", id);
                node_read(h, id);
            } else if (c == 'r') {
                node_read(h, id);
            } else if (c == 'q') {
                break;
            }
            /* les autres caractères (dont '\n') sont ignorés */
        }
    }

    printf("[node %d] cleanup...\n", id);
    cdsm_cleanup(h);
    return 0;
}
