#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <semaphore.h>
#include <pthread.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "cdsm_common.h" /* macros IPS_* disponibles */
#include "cdsm_proto.h"
#include "cdsm_delta.h"
#include "cdsm_sessions.h"
#include <openssl/crypto.h>

extern void Log(unsigned short int mode,char *message);
extern int establish_connection(connection_info_t* , const char* , int );
extern char *find_local_ip_in_network_cidr(const char *);
extern unsigned long calculate_crc32(const void *, size_t);   /* R-10 */
/* Verrou de la SHM : robuste au crash (D-5), remplace sem_wait/sem_post. */
extern int cdsm_shm_lock(cdsm_shm_info_t *);
extern int cdsm_shm_unlock(cdsm_shm_info_t *);
void* update_shm(void* ); 

//Globales
static __thread char buff[4096]; /* buffer de Logging thread-local */

/* R-2 : ce thread est UNIQUE. Un client qui se connecte puis se tait ne doit
   pas geler la réception de snapshots de tout le nœud (même défaut que le
   listener de jeton, cf. tests/unit/test_token_listener). SO_RCVTIMEO borne
   chaque lecture ; un transfert légitime qui progresse le réinitialise. */
#define CDSM_DATA_RECV_TIMEOUT_MS 5000

/* R-2 : borne d'allocation dérivée de la SHM locale. Un pair légitime
   n'émet jamais plus que compressBound(shm_size) + tag + header. Le slack
   permet de lire et de diagnostiquer un désaccord de taille SHM modéré
   (D-14) ; au-delà, la trame est refusée sans allocation. */
#define CDSM_FRAME_SIZE_SLACK (64u * 1024u)

// Prépare le socket d'écoute s'il n'est pas déjà créé
static int ensure_listener(cdsm_shm_info_t *shm_info) {
    if (shm_info->listener_fd > 0) return 0;
    int server_fd;
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));   /* R-19 : sin_zero propre */
    int opt = 1;
    char* local_ip = find_local_ip_in_network_cidr(cidr); // Récupération de l'IP

    if (!local_ip) {
        snprintf(buff,sizeof(buff), "[refresh_shm.c] Aucune IP trouvée pour le CIDR");
        Log(LOG_ERR,buff);
        return -1;
    }

    // Création du socket
    if ((server_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)) == -1) {
        snprintf(buff,sizeof(buff), "[refresh_shm.c] Error socket : %s",strerror(errno));
        Log(LOG_ERR,buff);
        free(local_ip);
        return -1;
    }

    // Configuration de l'adresse
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    
    // Conversion de l'IP locale en format réseau
    if (inet_pton(AF_INET, local_ip, &address.sin_addr) != 1) {
        snprintf(buff,sizeof(buff), "[refresh_shm.c] Error inet_pton : %s",strerror(errno));
        Log(LOG_ERR,buff);
        free(local_ip);
        close(server_fd);
        return -1;
    }

    // Options du socket
    if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt))) {
        snprintf(buff,sizeof(buff), "[refresh_shm.c] Error setsockopt : %s",strerror(errno));
        Log(LOG_ERR,buff);
        free(local_ip);
        close(server_fd);
        return -1;
    }

    // Bind spécifique à l'interface
    if (bind(server_fd, (struct sockaddr*)&address, sizeof(address)) < 0) {
        snprintf(buff,sizeof(buff), "[refresh_shm.c] Error bind : %s",strerror(errno));
        Log(LOG_ERR,buff);
        free(local_ip);
        close(server_fd);
        return -1;
    }

    free(local_ip); // Libération de la mémoire

    // Mise en écoute des connexions entrantes
    if (listen(server_fd, 5) < 0) {
        snprintf(buff,sizeof(buff), "[refresh_shm.c] Error listen : %s",strerror(errno));
        Log(LOG_ERR,buff);
        close(server_fd);
        return -1;
    }

    int flags = fcntl(server_fd, F_GETFL, 0);
    if (flags == -1 || fcntl(server_fd, F_SETFL, flags | O_NONBLOCK) == -1) {
        /* R-19 : select() fonctionne aussi sur un listener bloquant ; on
           trace l'echec au lieu d'appliquer -1 | O_NONBLOCK. */
        snprintf(buff,sizeof(buff), "[refresh_shm.c] Passage du listener en non bloquant impossible [%s]", strerror(errno));
        Log(LOG_WARN,buff);
    }
    shm_info->listener_fd = server_fd;
    snprintf(buff,sizeof(buff), "[refresh_shm.c] Listener prêt sur %d.",port);
    Log(LOG_INFO,buff);
    return 0;
}

static void close_listener(cdsm_shm_info_t *shm_info) {
    /* atomic_exchange : cleanup peut fermer le même fd en parallèle. Seul
       l'appel qui obtient l'ancienne valeur > 0 le ferme ; l'autre voit -1. */
    int fd = atomic_exchange(&shm_info->listener_fd, -1);
    if (fd > 0) close(fd);
}


/* Fragmentation (proto v9) : réassemblage par IP source.
   update_shm est le seul thread à toucher cette table (pas de verrou).
   Une nouvelle epoch du même pair abandonne un assemblage incomplet ;
   les assemblages trop anciens expirent après CDSM_FRAG_TTL_SEC. */
#define CDSM_FRAG_SLOTS 8

typedef struct {
    int active;
    char peer_ip[INET_ADDRSTRLEN];
    uint64_t epoch;
    uint32_t total_frags;
    uint32_t total_len;
    uint32_t received;
    size_t got_bytes;
    unsigned char *buf;
    unsigned char *seen;
    time_t last;
} cdsm_frag_slot_t;

static cdsm_frag_slot_t g_frag_slots[CDSM_FRAG_SLOTS];

static void frag_slot_clear(cdsm_frag_slot_t *s) {
    free(s->buf);
    free(s->seen);
    memset(s, 0, sizeof(*s));
}

static void frag_reset_all(void) {
    for (int i = 0; i < CDSM_FRAG_SLOTS; i++) frag_slot_clear(&g_frag_slots[i]);
}

/* Traite un fragment (déjà déchiffré/décompressé).
   Retourne 1 si le payload interne est complet (*out_buf, *out_len : buffer
   réassemblé à libérer par l'appelant), 0 si mémorisé (en attente),
   -1 si rejeté. */
static int frag_handle(const char *peer_ip, uint64_t epoch,
                       const unsigned char *payload, size_t len,
                       size_t max_total, unsigned char **out_buf, size_t *out_len) {
    cdsm_frag_view_t v;
    if (cdsm_frag_parse(payload, len, max_total, &v) != 0) return -1;

    time_t now = time(NULL);
    cdsm_frag_slot_t *slot = NULL;
    cdsm_frag_slot_t *free_slot = NULL;
    for (int i = 0; i < CDSM_FRAG_SLOTS; i++) {
        cdsm_frag_slot_t *s = &g_frag_slots[i];
        if (s->active && now - s->last > (time_t)CDSM_FRAG_TTL_SEC) {
            frag_slot_clear(s);
        }
        if (!s->active) {
            if (!free_slot) free_slot = s;
            continue;
        }
        if (strcmp(s->peer_ip, peer_ip) == 0) {
            if (s->epoch != epoch) {
                /* Nouvel snapshot du pair : abandonner l'ancien assemblage. */
                frag_slot_clear(s);
                if (!free_slot) free_slot = s;
            } else {
                slot = s;
            }
            break;
        }
    }
    if (!slot) {
        slot = free_slot;
        if (!slot) return -1; /* table pleine (8 pairs concurrents max) */
        memset(slot, 0, sizeof(*slot));
        slot->buf = calloc(1, v.total_len);
        slot->seen = calloc(1, v.total);
        if (!slot->buf || !slot->seen) {
            frag_slot_clear(slot);
            return -1;
        }
        snprintf(slot->peer_ip, sizeof(slot->peer_ip), "%s", peer_ip);
        slot->epoch = epoch;
        slot->total_frags = v.total;
        slot->total_len = v.total_len;
        slot->active = 1;
    } else {
        if (slot->total_frags != v.total || slot->total_len != v.total_len) {
            frag_slot_clear(slot);
            return -1;
        }
    }
    slot->last = now;
    if (slot->seen[v.index] == 0) {
        slot->seen[v.index] = 1;
        slot->received++;
        slot->got_bytes += v.chunk_len;
        memcpy(slot->buf + v.offset, v.chunk, v.chunk_len);
    }
    if (slot->received == slot->total_frags && slot->got_bytes == (size_t)slot->total_len) {
        *out_buf = slot->buf;
        *out_len = slot->total_len;
        free(slot->seen);
        memset(slot, 0, sizeof(*slot)); /* buf transféré à l'appelant */
        return 1;
    }
    return 0;
}

// Fonction exécutée par le thread pour mettre à jour la mémoire partagée sur les noeuds distants

void* update_shm(void* arg) {
    cdsm_shm_info_t* shm_info = (cdsm_shm_info_t*)arg;
    
    shm_info->listener_fd = -1;
    while (1) {
        // Vérification atomique de la condition de sortie
        pthread_mutex_lock(&shm_info->lock);
        if (shm_info->stop_thread) {
            pthread_mutex_unlock(&shm_info->lock);
            break;
        }
        pthread_mutex_unlock(&shm_info->lock);
        if (ensure_listener(shm_info) != 0) {
            sleep(1);
            continue;
        }
        /* Copie locale atomique : cleanup peut remplacer listener_fd par -1
           pendant cette itération. Toutes les opérations sur le fd utilisent
           donc cette même valeur, jamais un relais entre deux états. */
        int lfd = atomic_load(&shm_info->listener_fd);
        if (lfd <= 0) { sleep(1); continue; }
        fd_set rfds; FD_ZERO(&rfds); FD_SET(lfd, &rfds);
        struct timeval tv; tv.tv_sec = 1; tv.tv_usec = 0; // réactivité rapide à l'arrêt
        int sel = select(lfd + 1, &rfds, NULL, NULL, &tv);
        if (sel <= 0) continue; // timeout ou erreur (ignorée ici)
        if (atomic_load(&shm_info->stop_thread)) break;
        struct sockaddr_in addr; socklen_t alen = sizeof(addr);
        int cfd = accept(lfd, (struct sockaddr*)&addr, &alen);
        if (cfd < 0) continue;
        /* R-21 : le fd accepté ne doit pas fuir dans un exec du démon. */
        int cfd_flags = fcntl(cfd, F_GETFD);
        if (cfd_flags >= 0) (void)fcntl(cfd, F_SETFD, cfd_flags | FD_CLOEXEC);
        /* Proto v6 : la session est choisie par l'IP source du pair. */
        char peer_ip[INET_ADDRSTRLEN];
        if (!inet_ntop(AF_INET, &addr.sin_addr, peer_ip, sizeof(peer_ip)))
            snprintf(peer_ip, sizeof(peer_ip), "(illisible)");
        /* R-2 : sans ce timeout, un client muet immobilise le thread unique
           de réception et gèle la synchronisation de tout le nœud. */
        struct timeval rtv;
        rtv.tv_sec  = CDSM_DATA_RECV_TIMEOUT_MS / 1000;
        rtv.tv_usec = (CDSM_DATA_RECV_TIMEOUT_MS % 1000) * 1000;
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
        /* R-2 : borne l'allocation au pire cas d'un pair de MÊME taille SHM
           (+ slack pour diagnostiquer un écart modéré, cf. D-14). */
        size_t frame_max = (size_t)CDSM_CRYPTO_HEADER_SIZE
                         + (size_t)CDSM_ZLIB_BOUND(shm_info->shm_size)
                         + (size_t)CDSM_AES_TAG_SIZE
                         + (size_t)CDSM_FRAME_SIZE_SLACK;
        void *payload = NULL;
        ssize_t rlen = cdsm_recv_block_max(cfd, &payload, frame_max);
        int recv_errno = errno;
        close(cfd);
        if (rlen < 0) {
            __sync_fetch_and_add(&shm_info->stat_frames_rejected, 1);
            /* R-5 : ne pas avaler l'erreur. EOF (ECONNRESET), CRC invalide
               (EBADMSG), protocole incompatible (EPROTO) ou trame hors borne
               (EINVAL) doivent laisser une trace exploitable. */
            if (recv_errno == EINVAL) {
                snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Reception du snapshot refusee: trame hors borne (max %zu octets pour shm_size=%zu) — verifier la taille SHM sur les noeuds (D-14)\n", frame_max, shm_info->shm_size);
            } else {
                snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Reception du snapshot echouee [%s]\n", strerror(recv_errno));
            }
            Log(LOG_ERR,buff);
        } else if (rlen > 0) {
            size_t min_header = sizeof(unsigned long long) + sizeof(uint32_t) + sizeof(uint32_t) + CDSM_NONCE_WIRE_SIZE;
            if (rlen <= (ssize_t)min_header) {
                __sync_fetch_and_add(&shm_info->stat_frames_rejected, 1);
                /* R-5 : paquet trop court pour contenir le header crypto. */
                snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Paquet rejete: trop court (%zd octets, minimum %zu)\n", rlen, min_header);
                Log(LOG_WARN,buff);
            } else {
                unsigned char *ptr = (unsigned char*)payload;
                unsigned long long incoming_epoch = cdsm_get_le64(ptr); ptr += sizeof(unsigned long long);
                uint32_t orig_size32 = cdsm_get_le32(ptr); ptr += sizeof(uint32_t);
                uint32_t cipher_size32 = cdsm_get_le32(ptr); ptr += sizeof(uint32_t);
                unsigned char nonce[CDSM_NONCE_WIRE_SIZE]; memcpy(nonce, ptr, CDSM_NONCE_WIRE_SIZE); ptr += CDSM_NONCE_WIRE_SIZE;
                size_t remaining = (size_t)rlen - min_header;
                if (remaining != cipher_size32) {
                    __sync_fetch_and_add(&shm_info->stat_frames_rejected, 1);
                    /* R-5 : taille de corps incohérente = trame corrompue ou
                       tronquée ; le tag GCM n'est même pas atteint. */
                    snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Paquet rejete: taille de corps incoherente (recue=%zu, annoncee=%u)\n", remaining, cipher_size32);
                    Log(LOG_WARN,buff);
                } else if (cipher_size32 < CDSM_AES_TAG_SIZE) {
                    __sync_fetch_and_add(&shm_info->stat_frames_rejected, 1);
                    /* R-5 : trop court pour contenir un tag GCM. */
                    snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Paquet rejete: corps trop court pour un tag GCM (%u < %d)\n", cipher_size32, CDSM_AES_TAG_SIZE);
                    Log(LOG_WARN,buff);
                } else if ((uint64_t)orig_size32 != (uint64_t)shm_info->shm_size) {
                    __sync_fetch_and_add(&shm_info->stat_frames_rejected, 1);
                    /* D-14 : orig_size est la taille SHM de l'emetteur. Taille
                       differente = structures applicatives differentes : la copie
                       tronquerait (emetteur plus grand) ou complerait au zero
                       (emetteur plus petit) SANS BRUIT — les deux noeuds croiraient
                       converger avec des layouts differents. On rejette avant meme
                       d'accepter l'epoch, et on journalise : l'operateur doit
                       aligner la taille SHM sur tous les noeuds.
                       Oracle : scenario S8 du harnais netns. */
                    snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Snapshot REJETE: taille SHM incompatible (recue=%u, locale=%zu) — aligner la taille SHM sur tous les noeuds (epoch=%llu)\n", orig_size32, shm_info->shm_size, (unsigned long long)incoming_epoch);
                    Log(LOG_ERR,buff);
                } else {
                    unsigned char *cipher_ptr = ptr;
                    /* Proto v6 : la clé est celle de la session partagée avec
                       l'IP source. On essaie la courante puis la précédente
                       (handshakes simultanés dans les deux sens). Aucun repli
                       sur une clé dérivée du secret statique. */
                    unsigned char sess_keys[2][32];
                    int nkeys = cdsm_sessions_candidates(peer_ip, sess_keys);
                    if (nkeys == 0) {
                        __sync_fetch_and_add(&shm_info->stat_frames_no_session, 1);
                        snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Snapshot rejete: aucune session avec %s (handshake pas encore fait ou expire)\n", peer_ip);
                        Log(LOG_WARN,buff);
                    } else {
                        unsigned char aad[CDSM_AAD_SIZE];
                        cdsm_build_aad(aad, (uint64_t)incoming_epoch, orig_size32);
                        /* Capacite de decompression : orig_size + 1 (plein/delta)
                           ou au moins un fragment complet (proto v9). L'AAD reste
                           epoch|orig_size (taille SHM, controle D-14). */
                        size_t plain_cap = (size_t)orig_size32 + 1u;
                        const size_t frag_cap = (size_t)CDSM_FRAG_HEADER_SIZE + (size_t)CDSM_FRAG_CHUNK_SIZE;
                        if (plain_cap < frag_cap) plain_cap = frag_cap;
                        unsigned char *plain = NULL;
                        size_t plain_len = 0;
                        for (int k = 0; k < nkeys && !plain; k++) {
                            unsigned char key[32], iv[CDSM_AES_GCM_IV_SIZE];
                            plain_len = plain_cap;
                            if (cdsm_derive_frame_key(sess_keys[k], nonce, CDSM_NONCE_WIRE_SIZE, key) == 0 &&
                                cdsm_derive_frame_iv(sess_keys[k], nonce, CDSM_NONCE_WIRE_SIZE, iv) == 0) {
                                plain = cdsm_decrypt_uncompress(cipher_ptr, cipher_size32, &plain_len,
                                                                key, iv, plain_cap, aad, sizeof(aad));
                            }
                            OPENSSL_cleanse(key, sizeof(key));
                            if (plain && plain_len > plain_cap) { free(plain); plain = NULL; }
                        }
                        OPENSSL_cleanse(sess_keys, sizeof(sess_keys));

                        /* Proto v9 : fragment de snapshot -> réassemblage par pair. */
                        int frag_pending = 0;
                        int frag_rejected = 0;
                        if (plain && cdsm_payload_kind(plain, plain_len) == (int)CDSM_PAYLOAD_FRAGMENT) {
                            unsigned char *assembled = NULL;
                            size_t assembled_len = 0;
                            int frc = frag_handle(peer_ip, (uint64_t)incoming_epoch,
                                                  plain, plain_len,
                                                  shm_info->shm_size + 1u,
                                                  &assembled, &assembled_len);
                            free(plain);
                            plain = NULL;
                            if (frc == 1) {
                                plain = assembled;
                                plain_len = assembled_len;
                            } else if (frc == 0) {
                                frag_pending = 1;
                            } else {
                                frag_rejected = 1;
                                __sync_fetch_and_add(&shm_info->stat_frames_rejected, 1);
                                snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Fragment de snapshot rejete (epoch=%llu, taille=%zu, shm_size=%zu)\n", (unsigned long long)incoming_epoch, plain_len, shm_info->shm_size);
                                Log(LOG_WARN,buff);
                            }
                        }

                        if (!plain) {
                            if (!frag_pending && !frag_rejected) {
                                __sync_fetch_and_add(&shm_info->stat_decrypt_fail, 1);
                                snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Snapshot rejete: dechiffrement impossible avec les sessions de %s (epoch=%llu)\n", peer_ip, (unsigned long long)incoming_epoch);
                                Log(LOG_WARN,buff);
                            }
                        } else {
                            /* Proto v8/v9 : payload interne plein (kind=0) ou delta (kind=1). */
                            int payload_kind = cdsm_payload_kind(plain, plain_len);
                            uint64_t delta_base_epoch = 0;
                            uint32_t delta_base_crc = 0;
                            int payload_ok = 0;
                            if (payload_kind == (int)CDSM_PAYLOAD_FULL) {
                                payload_ok = cdsm_payload_full_ok(plain, plain_len, shm_info->shm_size);
                            } else if (payload_kind == (int)CDSM_PAYLOAD_DELTA) {
                                payload_ok = (cdsm_payload_delta_parse(plain, plain_len, shm_info->shm_size,
                                                                       &delta_base_epoch, &delta_base_crc) == 0);
                            }
                            if (!payload_ok) {
                                __sync_fetch_and_add(&shm_info->stat_frames_rejected, 1);
                                snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Snapshot rejete: payload interne invalide (kind=%d, taille=%zu, shm_size=%zu)\n", payload_kind, plain_len, shm_info->shm_size);
                                Log(LOG_WARN,buff);
                            } else {
                                int accept = 0;
                                unsigned long long local_epoch = 0;
                                cdsm_merge_fn_t merge_fn;
                                void *merge_ctx;
                                pthread_mutex_lock(&shm_info->lock);
                                local_epoch = shm_info->shm_epoch;
                                merge_fn = shm_info->merge_fn;
                                merge_ctx = shm_info->merge_ctx;
                                if (payload_kind == (int)CDSM_PAYLOAD_DELTA && merge_fn) {
                                    /* Le merge par cle (F-1) raisonne sur la table
                                       complete : un delta n'est jamais applique ici. */
                                    accept = 0;
                                } else if (merge_fn) {
                                    /* F-1 : fusion par clé. L'epoch globale n'est
                                       plus un critère de rejet : deux snapshots
                                       d'epoch différentes peuvent porter des clés
                                       absentes de l'autre côté. On fusionne
                                       toujours, puis on adopte max(epoch). */
                                    accept = 1;
                                } else if (payload_kind == (int)CDSM_PAYLOAD_DELTA) {
                                    /* Un delta exige un etat local initialise et une
                                       epoch strictement plus recente ; la base
                                       (CRC) est verifiee sous le verrou SHM. */
                                    accept = (incoming_epoch > shm_info->shm_epoch && shm_info->shm_initialized);
                                } else if (incoming_epoch > shm_info->shm_epoch) {
                                    shm_info->shm_epoch = incoming_epoch; accept = 1;
                                } else if (incoming_epoch == shm_info->shm_epoch && !shm_info->shm_initialized) {
                                    // Cas initial: accepter même epoch si nous n'avons encore aucun contenu significatif
                                    accept = 1;
                                } else if (incoming_epoch < shm_info->shm_epoch && !shm_info->shm_initialized) {
                                    // Epoch entrante plus faible mais nous ne sommes pas encore initialisés :
                                    // on accepte pour permettre la synchronisation initiale (évite le blocage
                                    // quand un pair a un epoch plus petit suite à un redémarrage avec epoch aléatoire).
                                    shm_info->shm_epoch = incoming_epoch; accept = 1;
                                }
                                pthread_mutex_unlock(&shm_info->lock);
                                if (accept) {
                                    if (cdsm_shm_lock(shm_info) != 0) {
                                        /* Le verrou est la seule chose qui empeche
                                           d'écrire pendant que l'application écrit :
                                           sans lui ce snapshot deviendrait une image
                                           dechiree partagee avec tout le cluster. On
                                           n'applique donc PAS.
                                           Residu assume : l'epoch a deja ete adoptee
                                           au bloc « accept » (mode memcpy), ce noeud
                                           annonce donc une epoch dont il n'a pas le
                                           contenu. On ne la remet pas en arriere — un
                                           rollback rouvrirait la porte aux snapshots
                                           plus anciens. Le prochain snapshot (epoch
                                           superieure) repartira de l'emetteur. */
                                        snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Snapshot recu mais NON applique: verrou SHM indisponible (epoch=%llu)\n", (unsigned long long)incoming_epoch);
                                        Log(LOG_ERR,buff);
                                    } else {
                                        int applied = 1;
                                        if (payload_kind == (int)CDSM_PAYLOAD_DELTA) {
                                            unsigned long cur_crc = calculate_crc32(shm_info->shm_ptr, shm_info->shm_size);
                                            if (!shm_info->shm_initialized || cur_crc != (unsigned long)delta_base_crc) {
                                                applied = 0;
                                                __sync_fetch_and_add(&shm_info->stat_frames_rejected, 1);
                                                snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Delta REJETE: base locale differente (base_crc=0x%08x, locale=0x%08lx, base_epoch=%llu, epoch=%llu)\n", delta_base_crc, cur_crc, (unsigned long long)delta_base_epoch, (unsigned long long)incoming_epoch);
                                                Log(LOG_WARN,buff);
                                            } else if (cdsm_payload_delta_apply((unsigned char *)shm_info->shm_ptr, shm_info->shm_size, plain, plain_len) != 0) {
                                                applied = 0;
                                                __sync_fetch_and_add(&shm_info->stat_frames_rejected, 1);
                                                snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Delta REJETE: application impossible (epoch=%llu)\n", (unsigned long long)incoming_epoch);
                                                Log(LOG_ERR,buff);
                                            }
                                        } else if (merge_fn) {
                                            int mrc = merge_fn(merge_ctx, plain + 1, plain_len - 1);
                                            if (mrc < 0) {
                                                applied = 0;
                                                __sync_fetch_and_add(&shm_info->stat_frames_rejected, 1);
                                                snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Snapshot REJETE par le merge: code %d (epoch=%llu)\n", mrc, (unsigned long long)incoming_epoch);
                                                Log(LOG_ERR,buff);
                                            }
                                        } else {
                                            memcpy(shm_info->shm_ptr, plain + 1, shm_info->shm_size);
                                        }
                                        if (applied) {
                                            /* R-10 : mémoriser le CRC de l'état appliqué
                                               en mode memcpy/delta pour que update_dsm ne
                                               le re-diffuse pas comme une mutation locale.
                                               En mode merge, on ne marque PAS ce CRC comme
                                               distant : après fusion, le CRC local est un
                                               nouvel état (union) que update_dsm doit
                                               pouvoir rediffuser, et un merge sans effet ne
                                               doit pas masquer une mutation locale en
                                               attente. */
                                            unsigned long applied_crc = calculate_crc32(shm_info->shm_ptr, shm_info->shm_size);
                                            cdsm_shm_unlock(shm_info);
                                            pthread_mutex_lock(&shm_info->lock);
                                            if (payload_kind == (int)CDSM_PAYLOAD_DELTA) {
                                                shm_info->shm_epoch = incoming_epoch;
                                                shm_info->remote_crc = applied_crc;
                                                shm_info->remote_crc_valid = 1;
                                                __sync_fetch_and_add(&shm_info->stat_delta_recv, 1);
                                            } else if (merge_fn) {
                                                if (incoming_epoch > shm_info->shm_epoch)
                                                    shm_info->shm_epoch = incoming_epoch;
                                                shm_info->remote_crc_valid = 0;
                                            } else {
                                                shm_info->remote_crc = applied_crc;
                                                shm_info->remote_crc_valid = 1;
                                            }
                                            if (!shm_info->shm_initialized) shm_info->shm_initialized = 1;
                                            pthread_mutex_unlock(&shm_info->lock);
                                            __sync_fetch_and_add(&shm_info->stat_snapshots_recv, 1);
                                        } else {
                                            cdsm_shm_unlock(shm_info);
                                        }
                                    }
                                } else {
                                    /* R-5 : un snapshot obsolète est normal (doublon, écho),
                                       mais il doit être traçable au niveau INFO. */
                                    snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Snapshot ignore: epoch %llu <= locale %llu (deja initialise)\n", (unsigned long long)incoming_epoch, local_epoch);
                                    Log(LOG_INFO,buff);
                                }
                            }
                            free(plain);
                        }
                    }
                }
            }
        }
        if (payload) free(payload);
    }
    close_listener(shm_info);
    frag_reset_all();
    return NULL;
}

