/* test_scan_local.c — find_local_ip_in_network_cidr : résultat et réentrance.
 *
 * Correctif visé : la fonction formatait l'IP avec inet_ntoa(), qui rend un
 * buffer statique partagé et n'est pas garantie réentrante par POSIX. Elle est
 * appelée par plusieurs threads (scan, diffusion, init). Le correctif passe à
 * inet_ntop() dans un buffer local.
 *
 * Oracle de réentrance : la glibc locale ne reproduit pas la course (buffer
 * probablement TLS, fenêtre trop étroite). On INTERPOSE donc ici une
 * inet_ntoa() volontairement non réentrante (buffer statique + point de
 * scheduling), qui est celle que l'ancien code appelait. L'éditeur de liens
 * dynamique résout le symbole de la bibliothèque vers cette définition, car
 * l'exécutable passe avant libc.
 *   - ancien code (inet_ntoa) : deux threads formatent des IP différentes,
 *     sched_yield() laisse l'autre écraser le buffer avant le strdup ->
 *     résultats croisés, test en échec ;
 *   - code corrigé (inet_ntop) : cette fonction n'est jamais appelée.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>
#include <sched.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <arpa/inet.h>

extern char *find_local_ip_in_network_cidr(const char *lan_cidr);

#define NTHREADS 8
#define NCALLS   500

static int fails = 0;

static void check(int cond, const char *label, const char *detail) {
    if (cond) {
        printf("  PASS %s\n", label);
    } else {
        fails++;
        printf("  FAIL %s%s%s\n", label, detail ? " : " : "", detail ? detail : "");
    }
}

/* Interposition : sémantique d'une inet_ntoa non réentrante. Le yield après
   formatage élargit la fenêtre entre l'écriture du buffer statique et sa
   lecture par l'appelant (strdup). */
char *inet_ntoa(struct in_addr in) {
    static char buf[INET_ADDRSTRLEN];
    unsigned char *p = (unsigned char *)&in.s_addr;
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
    sched_yield();
    return buf;
}

typedef struct {
    const char *cidr;
    const char *expect;
} job_t;

static void *worker(void *arg) {
    const job_t *j = (const job_t *)arg;
    long bad = 0;
    for (int i = 0; i < NCALLS; i++) {
        char *ip = find_local_ip_in_network_cidr(j->cidr);
        if (!ip) {
            if (bad++ == 0) printf("  FAIL worker[%s] : retour NULL\n", j->cidr);
            continue;
        }
        if (strcmp(ip, j->expect) != 0) {
            if (bad++ == 0)
                printf("  FAIL worker[%s] : attendu %s, recu %s (buffer partage)\n",
                       j->cidr, j->expect, ip);
        }
        free(ip);
    }
    return (void *)(intptr_t)bad;
}

/* Première adresse IPv4 locale hors 127/8 (interface « normale »). */
static int find_second_local_ip(char out[INET_ADDRSTRLEN]) {
    struct ifaddrs *ifa = NULL, *it;
    int found = 0;
    if (getifaddrs(&ifa) != 0) return 0;
    for (it = ifa; it; it = it->ifa_next) {
        if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET) continue;
        struct in_addr a = ((struct sockaddr_in *)it->ifa_addr)->sin_addr;
        uint32_t h = ntohl(a.s_addr);
        if ((h >> 24) == 127) continue;
        if (inet_ntop(AF_INET, &a, out, INET_ADDRSTRLEN)) { found = 1; break; }
    }
    freeifaddrs(ifa);
    return found;
}

int main(void) {
    printf("test_scan_local : find_local_ip_in_network_cidr\n");

    char *ip = find_local_ip_in_network_cidr("127.0.0.0/8");
    check(ip && strcmp(ip, "127.0.0.1") == 0,
          "127.0.0.0/8 -> 127.0.0.1 (adresse canonique)", ip ? ip : "NULL");
    free(ip);

    check(find_local_ip_in_network_cidr("127.0.0.0") == NULL,
          "CIDR sans '/' refuse proprement (NULL)", NULL);
    check(find_local_ip_in_network_cidr("pas-un-cidr/24") == NULL,
          "CIDR non IPv4 refuse proprement (NULL)", NULL);
    check(find_local_ip_in_network_cidr("127.0.0.0/33") == NULL,
          "prefixe hors [0,32] refuse proprement (NULL)", NULL);
    check(find_local_ip_in_network_cidr("127.0.0.0/24abc") == NULL,
          "prefixe avec caracteres parasites refuse (R-13)", NULL);

    /* Volet réentrance : deux CIDR qui désignent des IP locales DIFFÉRENTES.
       C'est la condition nécessaire pour qu'un buffer statique partagé rende
       un résultat croisé — un seul CIDR ne prouverait rien. */
    char second[INET_ADDRSTRLEN];
    if (!find_second_local_ip(second)) {
        printf("  SKIP volet concurrence : aucune 2e interface IPv4 locale\n");
    } else {
        char cidr_a[32], cidr_b[32];
        snprintf(cidr_a, sizeof(cidr_a), "127.0.0.0/8");
        snprintf(cidr_b, sizeof(cidr_b), "%s/32", second);
        job_t jobs[2] = { { cidr_a, "127.0.0.1" }, { cidr_b, second } };

        pthread_t th[NTHREADS];
        int created = 0;
        for (int i = 0; i < NTHREADS; i++) {
            if (pthread_create(&th[i], NULL, worker, &jobs[i % 2]) == 0) created++;
        }
        check(created == NTHREADS, "8 threads de test crees", NULL);

        long bad_total = 0;
        for (int i = 0; i < created; i++) {
            void *ret = NULL;
            pthread_join(th[i], &ret);
            bad_total += (long)(intptr_t)ret;
        }
        check(bad_total == 0,
              "appels concurrents sur 2 CIDR : aucun resultat croise",
              bad_total ? "inet_ntoa non reentrante (buffer statique partage)" : NULL);
    }

    printf("  ---- %d FAIL ----\n", fails);
    return fails == 0 ? 0 : 1;
}
