// cdsm_shm.h — Structure d'information de la mémoire partagée
#ifndef CDSM_SHM_H
#define CDSM_SHM_H
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>

/* ================================================================
 *  VERROU DE LA SHM — rupture d'ABI (v2)
 * ================================================================
 *  Jusqu'à v1, `shm_sem` était un `sem_t*` (sémaphore POSIX nommé) et les
 *  applications protégeaient leurs accès par :
 *
 *      sem_wait(h->shm_sem);  ...  sem_post(h->shm_sem);
 *
 *  Un `kill -9` pendant l'écriture laissait le sémaphore à 0 dans /dev/shm :
 *  il survivait au processus, et TOUT nœud suivant se bloquait à jamais
 *  dessus (les 3 threads internes, mais aussi l'application). C'est le
 *  défaut D-5.
 *
 *  Le sémaphore nommé est remplacé par un **robust mutex placé dans le
 *  segment lui-même** (D-5). Un robust mutex a deux propriétés que le
 *  sémaphore n'avait pas :
 *    - il est détecté comme "propriétaire mort" par le noyau : le prochain
 *      `pthread_mutex_lock` rend EOWNERDEAD au lieu de bloquer, donc aucun
 *      deadlock n'est possible après un crash ;
 *    - il vit dans le segment, donc il est recreé à chaque `cdsm_init`
 *      au lieu d'être hérité d'un processus mort.
 *
 *  PORTABILITÉ : `pthread_mutex_t` est un type **d'implémentation**. Deux
 *  nœuds ne partagent le mutex qu'au sein d'une MACHINE (le segment SHM est
 *  local, cf. README §contrainte de co-location), donc même sur du matériel
 *  hétérogène un nœud ne verrouille jamais le mutex d'un autre. Le mutex
 *  n'est donc jamais traversé par le réseau.
 *
 *  >> MIGRATION OBLIGATOIRE <<
 *  Remplacer dans le code applicatif :
 *      sem_wait(h->shm_sem)   ->  cdsm_shm_lock(h)
 *      sem_post(h->shm_sem)   ->  cdsm_shm_unlock(h)
 *  `shm_sem` reste dans la structure pour compatibilité binaire de la
 *  disposition mémoire, mais vaut NULL : le test `if (h && h->shm_sem)`
 *  que faisaient les anciens helpers devient un no-op SILENCIEUX, ce qui
 *  laisserait l'application sans protection. C'est pourquoi `cdsm_shm_lock`
 *  est l'unique voie supportée. */

/* Hook de merge applicatif (F-1 / proto v6+) :
 * appelé par refresh_shm.c SOUS le verrou SHM (cdsm_shm_lock) à la place du
 * memcpy quand il est installé. Le callback reçoit le payload distant déchiffré
 * (taille shm_size), fusionne dans sa propre table et réécrit shm_ptr.
 * Retour : 1 = état local modifié (update_dsm rediffusera), 0 = inchangé,
 * < 0 = rejet (la frame n'est pas appliquée, l'epoch locale n'est pas adoptée).
 * Ne jamais rappeler cdsm_shm_lock() depuis le callback (déjà détenu).
 * En mode merge, l'epoch n'est plus un critère de rejet : on fusionne toujours
 * et on adopte max(epoch locale, epoch distante). */
typedef int (*cdsm_merge_fn_t)(void *ctx, const unsigned char *remote, size_t remote_len);

typedef struct {
    void* shm_ptr;         // Pointeur vers la mémoire partagée (données applicatives)
    size_t shm_size;       // Taille de la mémoire partagée (données seules, hors en-tête)
    /* DEPRECATE (v2) : toujours NULL. Le verrou est désormais dans le segment,
       accessible par cdsm_shm_lock()/cdsm_shm_unlock(). Un appelant qui teste
       `if (h->shm_sem)` croit verrouiller alors qu'il ne verrouille pas. */
    void* shm_sem;         // @deprecated
    /* Robust mutex du segment (D-5). Pointeur vers l'en-tête interne.
       Usage concurrent par les 5 threads internes : ne pas y toucher
       directement, passer par cdsm_shm_lock()/cdsm_shm_unlock(). */
    pthread_mutex_t *shm_mtx;
    pthread_t shm_thread;  // Thread pour les mises à jour dsm
    pthread_t shm_thread2;  // Thread pour les mises à jour shm
    pthread_t shm_thread3;  // Thread pour les mises à jour des ips des noeuds du cluster
    pthread_t token_thread; // Thread listener jeton
    pthread_t handshake_thread; // Thread listener handshake token discovery
    pthread_mutex_t lock;
    /* atomic_int : lu sans verrou par les threads internes (scanlan,
       refresh_dsm, refresh_shm, jetons, handshake) et écrit par cleanup.
       `volatile` laissait une course (TSan, cleanup vs scanlan:515). */
    atomic_int stop_thread;         // Flag pour arrêter le thread
    /* atomic_int : cleanup ferme/réinitialise ce fd pendant que update_shm
       l'utilise dans select/accept (course TSan, libcdsm.c vs refresh_shm.c).
       L'échange atomique garantit qu'un seul des deux threads ferme le fd. */
    atomic_int listener_fd; // Socket d'écoute pour réception SHM
    int token_listener_fd; // Socket d'écoute pour jeton
    int handshake_listener_fd; // Socket d'écoute pour handshake (validation token)
    /* File d'attente d'initialisation des nouveaux noeuds (SHM à pousser) */
    char **pending_init;          // tableau d'IPs à initialiser
    int pending_init_count;       // nombre d'entrées utilisées
    int pending_init_capacity;    // capacité allouée
    unsigned long long shm_epoch; // numéro de version/epoch de la SHM
    int initial_populate_done;    // flag: envoi initial aux pairs déjà présents effectué
    int shm_initialized;          // flag: contenu significatif déjà appliqué (local ou distant)
    int first_scan_done; /* marque la complétion du premier scan réseau */
    /* R-10 : CRC du dernier snapshot distant appliqué. update_dsm compare le
       CRC local à cette valeur pour ne pas re-diffuser un état reçu (écho).
       Protégés par `lock`. */
    unsigned long remote_crc;
    int remote_crc_valid;
    /* R-28 : compteurs d'observabilité, journalisés au cleanup. Incrémentés
       par plusieurs threads via __sync_fetch_and_add (pas de verrou). */
    unsigned long stat_snapshots_sent;
    unsigned long stat_snapshots_recv;
    unsigned long stat_frames_rejected;
    unsigned long stat_decrypt_fail;
    unsigned long stat_echo_skipped;
    /* D-13 (limite de debit) : connexions au handshake refusees par la
       limite par IP source. Incremente par le listener, lu au cleanup. */
    unsigned long stat_handshake_throttled;
    /* Proto v6 : handshakes rejetes parce que le client ne prouve pas la PSK
       (tag_c invalide). Un non-membre n'obtient aucune reponse. */
    unsigned long stat_handshake_tag_rejects;
    /* Proto v6 : snapshots recus d'un pair sans session valide (ou chiffres
       avec une clé inconnue). Rejeter est normal au démarrage ou après un
       redémarrage ; un compteur qui grimpe en régime stable signale un
       désaccord de clés. */
    unsigned long stat_frames_no_session;
    /* Proto v8 : diffs incrementaux — snapshots delta emis / recus et appliques. */
    unsigned long stat_delta_sent;
    unsigned long stat_delta_recv;
    /* F-1 : hook de merge applicatif (NULL = comportement historique memcpy).
       Protégés par `lock` ; cdsm_set_merge_fn() les pose. */
    cdsm_merge_fn_t merge_fn;
    void *merge_ctx;
} cdsm_shm_info_t;

/* Installe (ou retire avec fn=NULL) le hook de merge. Retourne 0 ou -1. */
int cdsm_set_merge_fn(cdsm_shm_info_t *h, cdsm_merge_fn_t fn, void *ctx);

/* ================================================================
 *  En-tête interne posé par la bibliothèque EN TÊTE du segment.
 *  L'application ne le voit jamais : cdsm_init décale shm_ptr de
 *  sizeof(cdsm_shm_header_t) et arrondit au multiple de l'alignement.
 * ================================================================ */
typedef struct {
    uint32_t magic;        /* CDSM_SHM_MAGIC : le segment est bien à nous */
    uint32_t version;      /* version de la disposition (pour migration)  */
    size_t   data_size;    /* taille utile des données applicatives       */
    size_t   reserved;     /* evolution future                           */
    /* Le robust mutex doit être correctement aligné : on lui réserve un
       emplacement après un bourrage d'alignement calculé par le
       compilateur (_Alignas), ce qui évite toute hypothèse sur la taille. */
    pthread_mutex_t shm_mtx;
} cdsm_shm_header_t;

#define CDSM_SHM_MAGIC   0x4344534Du  /* 'CDSM' */
#define CDSM_SHM_VERSION 2u

/* Octets d'en-tête : taille arrondie à l'alignement du mutex, pour que
   shm_ptr reste correctement aligné pour les données de l'application. */
#define CDSM_SHM_HEADER_SIZE \
    ((sizeof(cdsm_shm_header_t) + 7u) & ~(size_t)7u)

/* ================================================================
 *  API de verrouillage (v2) — remplace sem_wait/sem_post
 * ================================================================
 *  Ces deux fonctions gèrent le cas EOWNERDEAD : si le propriétaire
 *  précédent est mort en tenant le verrou, le noyau le signale au lieu de
 *  nous laisser bloqués. On remet alors le verrou en état "consistent" et
 *  on journalise l'incident, car la section critique a pu être interrompue
 *  en plein milieu par le crash. */

/* Prend le verrou de la SHM. Retourne 0, ou -1 si l'instance est invalide.
   Ne bloque pas indéfiniment : si le propriétaire est mort, il répare. */
int  cdsm_shm_lock(cdsm_shm_info_t *h);

/* Relâche le verrou. Retourne 0, ou -1 si l'instance est invalide. */
int  cdsm_shm_unlock(cdsm_shm_info_t *h);

#endif // CDSM_SHM_H