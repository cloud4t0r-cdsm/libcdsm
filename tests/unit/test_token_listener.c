/* test_token_listener — un client silencieux ne doit pas geler le jeton.
 *
 * Le listener du jeton (port+2) est un thread UNIQUE. Sans timeout de
 * lecture, une connexion ouverte qui n'envoie jamais les 33 octets du
 * frame immobilise le read() pour toujours : plus aucune connexion
 * suivante n'est acceptee, la circulation du jeton est gelee pour tout
 * le cluster (DoS trivial, reproduit : has_jeton ne se leve jamais).
 *
 * Scenario :
 *   1) connexion C1, silencieuse
 *   2) connexion C2 avec un frame jeton valide ('1' + nonce + HMAC)
 *   3) has_jeton doit devenir 1 (le listener a du delaisser C1 apres
 *      son timeout et accepter C2)
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "cdsm_common.h"
#include "cdsm_crypto.h"

#define LISTEN_PORT 9832   /* le listener ecoute port+2 */

extern int has_jeton;

static int connect_local(int p) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(p);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    for (int i = 0; i < 50; i++) {
        if (connect(s, (struct sockaddr*)&a, sizeof(a)) == 0) return s;
        usleep(100000);   /* le listener n'est pas encore lie */
    }
    close(s);
    return -1;
}

int main(void) {
    token = "LISTENTEST";
    /* 8c : le listener jeton ne se lie plus a INADDR_ANY mais a l'IP locale
       du CIDR. Sans cidr, find_local_ip_in_network_cidr() partirait en
       strncpy(dst, NULL) ; avec 127.0.0.0/8 il rend 127.0.0.1, exactement
       l'adresse que connect_local() va chercher. */
    cidr  = "127.0.0.0/8";
    port  = LISTEN_PORT - 2;
    has_jeton = 0;
    cdsm_global_stop = 0;

    /* cdsm_shm_info_t minimal : le listener n'utilise que token_listener_fd
       et stop_thread (verifie par lecture de token_listener_thread). */
    cdsm_shm_info_t fake;
    memset(&fake, 0, sizeof(fake));
    fake.token_listener_fd = -1;

    pthread_t tl;
    if (pthread_create(&tl, NULL, token_listener_thread, &fake) != 0) {
        printf("test_token_listener : pthread_create echoue\n");
        return 1;
    }

    int c1 = connect_local(LISTEN_PORT);
    if (c1 < 0) {
        printf("test_token_listener : connexion C1 impossible\n");
        fake.stop_thread = 1; cdsm_global_stop = 1;
        pthread_join(tl, NULL);
        return 1;
    }
    usleep(300000);   /* le listener est cense etre bloque dans read(C1) */

    int c2 = connect_local(LISTEN_PORT);
    if (c2 >= 0) {
        unsigned char nonce[CDSM_NONCE_WIRE_SIZE], tag[CDSM_TOKEN_TAG_SIZE];
        cdsm_generate_nonce(nonce);
        /* Proto v6 : le listener verifie avec la sous-cle jeton. Sans
           cdsm_init, les cles sont a zero — on signe avec le meme materiau. */
        cdsm_hmac_tag(nonce, sizeof(nonce), cdsm_keys.token, sizeof(cdsm_keys.token), tag);
        char frame[1 + CDSM_NONCE_WIRE_SIZE + CDSM_TOKEN_TAG_SIZE];
        frame[0] = '1';
        memcpy(frame + 1, nonce, CDSM_NONCE_WIRE_SIZE);
        memcpy(frame + 1 + CDSM_NONCE_WIRE_SIZE, tag, CDSM_TOKEN_TAG_SIZE);
        send(c2, frame, sizeof(frame), MSG_NOSIGNAL);
    }

    /* Le listener doit delaisser C1 (timeout ~2 s) puis traiter C2. */
    int got = 0;
    /* 15 s : sous ASan et en charge CI, le timeout 2 s du client silencieux
       plus la file d'attente peuvent depasser 7 s (flake observe en
       concurrence de deux make check). */
    for (int i = 0; i < 150 && !got; i++) {   /* jusqu'a 15 s */
        /* has_jeton est protégé par le rwlock global : lecture sous rdlock
           (TSan signalait la lecture nue). */
        CDSM_GLOBALS_RDLOCK();
        got = has_jeton;
        CDSM_GLOBALS_RDUNLOCK();
        if (!got) usleep(100000);
    }

    fake.stop_thread = 1;
    cdsm_global_stop = 1;
    /* Fermer C1 AVANT le join : sans le correctif, le listener est bloque
       dans read(C1) ; l'EOF le reveille et le join revient. Sinon le test
       lui-meme pendrait au lieu de signaler l'echec. */
    if (c1 >= 0) close(c1);
    if (c2 >= 0) close(c2);
    pthread_join(tl, NULL);

    if (got) {
        printf("test_token_listener : PASS (jeton recu malgre le client silencieux)\n");
        return 0;
    }
    printf("test_token_listener : FAIL (listener gele par la connexion silencieuse)\n");
    return 1;
}
