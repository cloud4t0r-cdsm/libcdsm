/* cdsm_peers.h — Table des pairs du cluster (structure + API) */
#ifndef CDSM_PEERS_H
#define CDSM_PEERS_H

#include <stddef.h>

/* Taille de l'identité d'instance : 16 octets aléatoires par processus,
   générés au cdsm_init() et échangés lors du handshake. */
#define CDSM_IID_SIZE 16

/* Seuil d'échecs consécutifs avant retrait d'un pair de la table. */
#define CDSM_IP_PURGE_THRESHOLD 3

typedef struct {
    char     ip[16];                   /* IPv4 ASCII, ex: "10.99.0.2"    */
    unsigned char iid[CDSM_IID_SIZE];  /* identité d'instance du pair     */
    int      fail_count;               /* échecs de diffusion consécutifs  */
    int      token_fail_count;         /* échecs de passage du jeton       */
} cdsm_peer_t;

/* Table courante. Accès direct discouraged : préférer les fonctions ci-dessous
   (elles prennent cdsm_globals_rwlock). */
extern cdsm_peer_t *cdsm_peers;
extern int          cdsm_peer_count;

/* Recherche d'index — l'appelant doit déjà détenir au moins RDLOCK. */
int cdsm_peer_find_locked(const char *ip);

/* IP lexicographiquement minimale, ou NULL si table vide. La valeur est
   copiée dans un buffer thread-local : le pointeur reste valable après un
   remplacement de la table (R-14). */
const char *cdsm_peer_min_ip(void);

/* Copie de la table (libre de pointeurs partagés). À free() par l'appelant. */
cdsm_peer_t *cdsm_peers_snapshot(int *out_count);

/* Remplacement de la table + calcul des IP à ré-initialiser.
   "À ré-initialiser" = IP inconnue OU iid différente (pair redémarré).
   WRLOCK requis. Retourne un tableau de char* alloué (à free()), et renseigne
   *out_count / *out_added. */
char **cdsm_peers_replace_locked(cdsm_peer_t *new_peers, int n,
                                 int *out_count, int *out_added);

/* Retrait d'un pair. WRLOCK requis. Retourne 1 si retiré. */
int cdsm_peers_purge_locked(const char *ip);

/* Compteurs d'échecs (prennent le verrou eux-mêmes). */
int  cdsm_peers_record_failure(const char *ip);        /* 1 si purgé */
void cdsm_peers_record_success(const char *ip);
int  cdsm_peers_record_token_failure(const char *ip);  /* nouveau compteur */
void cdsm_peers_record_token_success(const char *ip);

/* Retire les pairs absents du scan courant. */
void cdsm_peers_prune_absent(cdsm_peer_t *seen, int n_seen);

/* R-6 : purge après scan. Un scan vide (n_seen == 0) est traité comme
   transitoire : la table est conservée, sinon un hoquet réseau ferait
   basculer le nœud en mode solo et purgerait tous ses pairs. */
void cdsm_peers_prune_after_scan(cdsm_peer_t *seen, int n_seen);

/* Libération totale (cdsm_cleanup). */
void cdsm_peers_free(void);

#endif /* CDSM_PEERS_H */