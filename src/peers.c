/* peers.c — Table des pairs du cluster.
 *
 * Remplace l'ancien trio de tableaux parallèles `open_ips` / `ip_infos` /
 * `cdsm_token_fail_counts`, qui se désynchronisaient (cf. AUDIT H-3 : index de
 * `ip_infos` désaligné de `open_ips` après un qsort). Ici un seul tableau
 * structuré : toute information associée à un pair est dans le même enregistrement.
 *
 * Chaque pair porte une **identité d'instance** (iid, 16 octets aléatoires
 * générés au cdsm_init). L'iid est échangée lors du handshake. C'est ce qui
 * permet de détecter un *redémarrage* : un pair qui reboot garde son IP mais
 * change d'iid, donc il est ré-enfilé dans pending_init même si aucun scan
 * n'a observé son absence (cas d'un downtime < intervalle de scan).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cdsm_common.h"
#include "cdsm_peers.h"

cdsm_peer_t *cdsm_peers = NULL;
int          cdsm_peer_count = 0;

static int peer_cmp_by_ip(const void *a, const void *b) {
    /* Tri NUMÉRIQUE (R-24) : `strcmp` plaçait 10.0.0.10 avant 10.0.0.9.
       L'ordre reste déterministe mais l'élection du jeton doit suivre l'ordre
       des adresses, pas l'ordre lexical des chaînes. */
    const char *sa = ((const cdsm_peer_t *)a)->ip;
    const char *sb = ((const cdsm_peer_t *)b)->ip;
    struct in_addr ia, ib;
    if (inet_pton(AF_INET, sa, &ia) == 1 && inet_pton(AF_INET, sb, &ib) == 1) {
        uint32_t va = ntohl(ia.s_addr);
        uint32_t vb = ntohl(ib.s_addr);
        if (va < vb) return -1;
        if (va > vb) return 1;
        return 0;
    }
    return strcmp(sa, sb);   /* repli : entrée inattendue */
}

int cdsm_peer_find_locked(const char *ip) {
    for (int i = 0; i < cdsm_peer_count; i++)
        if (strcmp(cdsm_peers[i].ip, ip) == 0) return i;
    return -1;
}

/* IP lexicographiquement minimale, ou NULL si table vide. R-14 : la valeur
   est copiée dans un buffer thread-local AVANT le déverrouillage. Rendre un
   pointeur vers la table après RDUNLOCK exposait l'appelant au free() du
   thread de scan (même famille que l'UAF de réélection, §2k). */
const char *cdsm_peer_min_ip(void) {
    static __thread char min_ip[16];
    min_ip[0] = '\0';
    CDSM_GLOBALS_RDLOCK();
    if (cdsm_peer_count > 0) {
        snprintf(min_ip, sizeof(min_ip), "%s", cdsm_peers[0].ip);
    }
    CDSM_GLOBALS_RDUNLOCK();
    return min_ip[0] ? min_ip : NULL;
}

/* Copie de la table courante. L'appelant possède le tableau et doit free().
   Aucune propriété de pointeur : copie profonde par valeur, donc aucun
   dangling possible même si la table est remplacée juste après. */
cdsm_peer_t *cdsm_peers_snapshot(int *out_count) {
    CDSM_GLOBALS_RDLOCK();
    int n = cdsm_peer_count;
    cdsm_peer_t *out = NULL;
    if (n > 0) {
        out = malloc((size_t)n * sizeof(cdsm_peer_t));
        if (out) memcpy(out, cdsm_peers, (size_t)n * sizeof(cdsm_peer_t));
        else n = 0;
    }
    CDSM_GLOBALS_RDUNLOCK();
    *out_count = n;
    return out;
}

/* Remplace la table par `new_peers` (n entrées) et retourne la liste des IP
   qui DOIVENT être ré-initialisées, allouée pour l'appelant (à free()).
   -> out_count = nombre d'IP retournées (0 si rien à faire).
   -> out_added : 1 si au moins une IP a été ajoutée (nouvelle incarnation).

   Une IP est « à ré-initialiser » si :
     - elle est absente de l'ancienne table (pair réellement nouveau), ou
     - elle est présente mais avec une iid différente (pair REDÉMARRÉ).

   L'appelant doit détenir CDSM_GLOBALS_WRLOCK(). */
char **cdsm_peers_replace_locked(cdsm_peer_t *new_peers, int n,
                                 int *out_count, int *out_added) {
    *out_count = 0;
    *out_added = 0;
    if (n < 0) n = 0;

    char **needs = NULL;
    int    needs_n = 0, cap = 0;

    for (int i = 0; i < n; i++) {
        int j = cdsm_peer_find_locked(new_peers[i].ip);
        int is_new = 0;
        if (j < 0) {
            is_new = 1;
        } else if (memcmp(cdsm_peers[j].iid, new_peers[i].iid, CDSM_IID_SIZE) != 0) {
            /* même IP, nouvelle instance => le pair a redémarré */
            is_new = 1;
            memcpy(cdsm_peers[j].iid, new_peers[i].iid, CDSM_IID_SIZE);
            cdsm_peers[j].fail_count = 0;
            cdsm_peers[j].token_fail_count = 0;
        } else {
            /* R-26 : pair stable (même iid). Le scan le voit au handshake,
               donc on lève le backoff de passage du jeton. En revanche on
               PRÉSERVE fail_count : le handshake peut répondre alors que le
               port de données est filtré ; sans cela, un échec de diffusion
               serait oublié à chaque scan et le seuil de purge jamais
               atteint. */
            new_peers[i].fail_count = cdsm_peers[j].fail_count;
            new_peers[i].token_fail_count = 0;
        }
        if (is_new) {
            char *dup = strdup(new_peers[i].ip);   /* R-15 : jamais NULL dans needs */
            if (!dup) continue;
            if (needs_n == cap) {
                int ncap = cap ? cap * 2 : 8;
                char **tmp = realloc(needs, (size_t)ncap * sizeof(char *));
                if (!tmp) { free(dup); break; }
                needs = tmp; cap = ncap;
            }
            needs[needs_n++] = dup;
        }
    }

    free(cdsm_peers);
    cdsm_peers = new_peers;
    cdsm_peer_count = n;
    if (cdsm_peer_count > 1)
        qsort(cdsm_peers, (size_t)cdsm_peer_count, sizeof(cdsm_peer_t), peer_cmp_by_ip);

    *out_count = needs_n;
    *out_added = needs_n > 0;
    return needs;
}

/* Retire un pair (purge après échecs répétés). L'appelant doit détenir WRLOCK. */
int cdsm_peers_purge_locked(const char *ip) {
    int idx = cdsm_peer_find_locked(ip);
    if (idx < 0) return 0;
    memmove(&cdsm_peers[idx], &cdsm_peers[idx + 1],
            (size_t)(cdsm_peer_count - idx - 1) * sizeof(cdsm_peer_t));
    cdsm_peer_count--;
    return 1;
}

/* Compteur d'échecs de diffusion. Retourne 1 si le pair vient d'être purgé.
   Prend le verrou lui-même (appelé hors contexte verrouillé). */
int cdsm_peers_record_failure(const char *ip) {
    int purged = 0;
    CDSM_GLOBALS_WRLOCK();
    int idx = cdsm_peer_find_locked(ip);
    if (idx >= 0) {
        cdsm_peers[idx].fail_count++;
        if (cdsm_peers[idx].fail_count >= CDSM_IP_PURGE_THRESHOLD)
            purged = cdsm_peers_purge_locked(ip);
    }
    CDSM_GLOBALS_WRUNLOCK();
    return purged;
}

void cdsm_peers_record_success(const char *ip) {
    CDSM_GLOBALS_WRLOCK();
    int idx = cdsm_peer_find_locked(ip);
    if (idx >= 0) cdsm_peers[idx].fail_count = 0;
    CDSM_GLOBALS_WRUNLOCK();
}

/* Compteur d'échecs de passage du jeton. Retourne le nouveau compteur
   (0 si le pair a disparu de la table). Le compteur est journalisé par
   l'appelant : il n'entre pas dans la décision de sauter un pair, qui reste
   fondée sur l'échec de connexion courant. */
int cdsm_peers_record_token_failure(const char *ip) {
    int count = 0;
    CDSM_GLOBALS_WRLOCK();
    int idx = cdsm_peer_find_locked(ip);
    if (idx >= 0) {
        count = ++cdsm_peers[idx].token_fail_count;
    }
    CDSM_GLOBALS_WRUNLOCK();
    return count;
}

void cdsm_peers_record_token_success(const char *ip) {
    CDSM_GLOBALS_WRLOCK();
    int idx = cdsm_peer_find_locked(ip);
    if (idx >= 0) cdsm_peers[idx].token_fail_count = 0;
    CDSM_GLOBALS_WRUNLOCK();
}

/* Purge les pairs dont l'iid n'est plus vue par le scan (pair parti). */
void cdsm_peers_prune_absent(cdsm_peer_t *seen, int n_seen) {
    CDSM_GLOBALS_WRLOCK();
    for (int i = cdsm_peer_count - 1; i >= 0; i--) {
        int found = 0;
        for (int j = 0; j < n_seen; j++) {
            if (strcmp(cdsm_peers[i].ip, seen[j].ip) == 0) { found = 1; break; }
        }
        if (!found) cdsm_peers_purge_locked(cdsm_peers[i].ip);
    }
    CDSM_GLOBALS_WRUNLOCK();
}

/* R-6 : un scan vide ne prouve pas que les pairs ont disparu — il peut
   signifier que la sonde locale a échoué (interface en cours de
   configuration, hoquet réseau). Purger sur cette seule base ferait passer
   le nœud en mode solo et écraserait l'état du cluster au retour. */
void cdsm_peers_prune_after_scan(cdsm_peer_t *seen, int n_seen) {
    if (n_seen <= 0) return;
    cdsm_peers_prune_absent(seen, n_seen);
}

void cdsm_peers_free(void) {
    CDSM_GLOBALS_WRLOCK();
    free(cdsm_peers);
    cdsm_peers = NULL;
    cdsm_peer_count = 0;
    CDSM_GLOBALS_WRUNLOCK();
}