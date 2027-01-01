#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <semaphore.h>
#include <pthread.h>
#include <errno.h>
#include <zlib.h> // Pour le calcul du CRC32
#include "cdsm_common.h"
#include "cdsm_proto.h"
#include "cdsm_delta.h"
#include "cdsm_send.h"
#include "cdsm_sessions.h"
#include <openssl/crypto.h>

extern void Log(unsigned short int mode,char *message);
extern int establish_connection(connection_info_t* , const char* , int );
extern void wait_for_jeton();
extern void release_jeton();
extern char *find_local_ip_in_network_cidr(const char *);
/* Verrou de la SHM : robuste au crash (D-5), remplace sem_wait/sem_post. */
extern int cdsm_shm_lock(cdsm_shm_info_t *);
extern int cdsm_shm_unlock(cdsm_shm_info_t *);
void broadcast_shm_to_cluster(cdsm_shm_info_t *inst, void* data, size_t size, unsigned long long epoch);
/* La gestion des échecs par IP est désormais portée par cdsm_peer_t (voir
   peers.c) : un seul tableau structuré au lieu de trois tableaux parallèles
   qui se désynchronisaient (open_ips / ip_infos / cdsm_token_fail_counts). */

void cdsm_flush_pending_init();
unsigned long calculate_crc32(const void *, size_t );
void* update_dsm(void* );

//
// Globales
static __thread char buff[4096]; /* buffer de Logging thread-local */

// Nouvelle fonction : diffusion à tous les noeuds connus sauf soi
/* Envoie une trame snapshot (fragment ou trame unique) déjà compressée. */
int cdsm_send_compressed_frame(const char *ip, const unsigned char session[32],
                               const unsigned char *comp, size_t comp_len,
                               uint64_t epoch, size_t shm_size) {
    unsigned char nonce[CDSM_NONCE_WIRE_SIZE], key[32], iv[CDSM_AES_GCM_IV_SIZE];
    size_t cipher_len = 0;
    unsigned char *cipher = NULL;
    if (cdsm_generate_nonce(nonce) == 0 &&
        cdsm_derive_frame_key(session, nonce, CDSM_NONCE_WIRE_SIZE, key) == 0 &&
        cdsm_derive_frame_iv(session, nonce, CDSM_NONCE_WIRE_SIZE, iv) == 0) {
        unsigned char aad[CDSM_AAD_SIZE];
        cdsm_build_aad(aad, epoch, (uint32_t)shm_size);
        cipher = cdsm_encrypt(comp, comp_len, &cipher_len, key, iv, aad, sizeof(aad));
    }
    OPENSSL_cleanse(key, sizeof(key));
    if (!cipher) return CDSM_SEND_ERR_OTHER;

    size_t header = sizeof(uint64_t) + sizeof(uint32_t) + sizeof(uint32_t) + CDSM_NONCE_WIRE_SIZE;
    size_t total = header + cipher_len;
    unsigned char *obuf = malloc(total);
    if (!obuf) { free(cipher); return CDSM_SEND_ERR_OTHER; }
    unsigned char *w = obuf;
    cdsm_put_le64(w, epoch); w += sizeof(uint64_t);
    cdsm_put_le32(w, (uint32_t)shm_size); w += sizeof(uint32_t);
    cdsm_put_le32(w, (uint32_t)cipher_len); w += sizeof(uint32_t);
    memcpy(w, nonce, CDSM_NONCE_WIRE_SIZE); w += CDSM_NONCE_WIRE_SIZE;
    memcpy(w, cipher, cipher_len);
    free(cipher);

    connection_info_t conn_info;
    if (establish_connection(&conn_info, ip, port) != 0) {
        free(obuf);
        return CDSM_SEND_ERR_CONNECT;
    }
    int rc = cdsm_send_block(conn_info.sockfd, obuf, total);
    close(conn_info.sockfd);
    free(obuf);
    return rc == 0 ? CDSM_SEND_OK : CDSM_SEND_ERR_OTHER;
}

/* Proto v8 : etat de l'emetteur pour les diffs incrementaux.
   g_bcast_lock serialise les diffusions (update_dsm et flush_pending_init
   peuvent appeler broadcast en parallele) et protege la reference
   g_delta_base (copie du dernier etat envoye avec succes a tous les pairs). */
static pthread_mutex_t g_bcast_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned char *g_delta_base = NULL;
static size_t g_delta_base_size = 0;
static uint64_t g_delta_base_epoch = 0;
static uint32_t g_delta_base_crc = 0;
static unsigned g_delta_streak = 0;

static void delta_base_clear(void) {
    free(g_delta_base);
    g_delta_base = NULL;
    g_delta_base_size = 0;
    g_delta_base_epoch = 0;
    g_delta_base_crc = 0;
    g_delta_streak = 0;
}

static void delta_base_commit(const void *data, size_t size, uint64_t epoch,
                              uint32_t crc, int used_delta) {
    if (!g_delta_base || g_delta_base_size != size) {
        unsigned char *nb = malloc(size ? size : 1);
        if (!nb) { delta_base_clear(); return; }
        free(g_delta_base);
        g_delta_base = nb;
        g_delta_base_size = size;
    }
    if (size) memcpy(g_delta_base, data, size);
    g_delta_base_epoch = epoch;
    g_delta_base_crc = crc;
    if (used_delta) g_delta_streak++; else g_delta_streak = 0;
}

/* `epoch` est capturée par l'appelant SOUS le verrou qui l'a incrémentée
   (R-4). La relire ici serait une course avec update_shm, qui peut adopter
   une epoch plus haute entre-temps : la frame partirait alors avec l'epoch
   d'un autre état que ses données.
   Proto v8 : envoie un delta par rapport au dernier etat livre avec succes
   a tous les pairs (si strictement plus petit qu'un plein et hors mode
   merge), sinon un snapshot plein. Toute defaillance (pair sans session,
   connexion/envoi echoue, mode merge, plafond de deltas consecutifs atteint)
   invalide la reference : la diffusion suivante repart en plein. */
void broadcast_shm_to_cluster(cdsm_shm_info_t *inst, void* data, size_t size, unsigned long long epoch) {
    /* Copie de la table des pairs sous verrou, I/O hors verrou.
       cdsm_peers_snapshot copie par valeur : aucun pointeur partage, donc
       aucun dangling si la table est remplacee pendant la diffusion. */
    int local_count = 0;
    cdsm_peer_t *local_peers = cdsm_peers_snapshot(&local_count);
    if (!local_peers || local_count == 0) {
        free(local_peers);
        snprintf(buff,sizeof(buff),"[refres_dsm.c][broadcast] Aucun noeud decouvert -> diffusion ignoree.");
        Log(LOG_INFO,buff);
        return;
    }

    pthread_mutex_lock(&g_bcast_lock);

    int merge_mode = 0;
    if (inst) {
        pthread_mutex_lock(&inst->lock);
        merge_mode = (inst->merge_fn != NULL);
        pthread_mutex_unlock(&inst->lock);
    }
    unsigned long crc = calculate_crc32(data, size);

    const unsigned char *base = NULL;
    uint64_t base_epoch = 0;
    uint32_t base_crc = 0;
    if (!merge_mode && g_delta_base && g_delta_base_size == size &&
        g_delta_streak < CDSM_DELTA_MAX_STREAK) {
        base = g_delta_base;
        base_epoch = g_delta_base_epoch;
        base_crc = g_delta_base_crc;
    }
    size_t inner_len = 0;
    int used_delta = 0;
    unsigned char *inner = cdsm_payload_encode((const unsigned char *)data, size,
                                               base, base ? size : 0,
                                               base_epoch, base_crc,
                                               &inner_len, &used_delta);
    if (!inner) {
        delta_base_clear();
        pthread_mutex_unlock(&g_bcast_lock);
        free(local_peers);
        snprintf(buff,sizeof(buff),"[refres_dsm.c][broadcast] Payload interne impossible (%zu octets) -> diffusion ignoree.", size);
        Log(LOG_ERR,buff);
        return;
    }

    char *local = find_local_ip_in_network_cidr(cidr);
    /* Compresse le payload interne : 1 fragment (<= 64 Kio, trame unique v8)
       ou N fragments prefixes de leur en-tete (proto v9). */
    size_t nfrag = 0;
    cdsm_comp_frag_t *frags = cdsm_prepare_fragments(inner, inner_len, &nfrag);
    free(inner);
    if (!frags) {
        if (!merge_mode) delta_base_clear();
        if (local) free(local);
        pthread_mutex_unlock(&g_bcast_lock);
        free(local_peers);
        return;
    }
    unsigned long sent_ok = 0;
    int all_ok = 1;
    for (int i = 0; i < local_count; ++i) {
        const char *ip = local_peers[i].ip;
        if (local && strcmp(local, ip) == 0) continue; // ne pas s'auto-envoyer

        /* Proto v6 : clé de session du pair (forward secrecy). Sans session
           valide — démarrage, pair redémarré, session expirée — on saute ce
           pair : le prochain scan la rétablit et la diffusion suivante
           l'atteindra. Aucun repli sur une clé dérivée du secret statique. */
        unsigned char session[32];
        if (cdsm_sessions_current(ip, session) != 0) {
            all_ok = 0;
            if (inst) __sync_fetch_and_add(&inst->stat_frames_no_session, 1);
            continue;
        }
        int peer_ok = 1;
        for (size_t f = 0; f < nfrag; f++) {
            int src = cdsm_send_compressed_frame(ip, session, frags[f].data,
                                                 frags[f].len, (uint64_t)epoch, size);
            if (src == CDSM_SEND_ERR_CONNECT) {
                all_ok = 0;
                peer_ok = 0;
                /* Échec de connexion → incrément fail_count ; purge si seuil atteint */
                if (cdsm_peers_record_failure(ip)) {
                    snprintf(buff,sizeof(buff),"[refres_dsm.c][broadcast] IP purgée après échecs répétés: %s", ip);
                    Log(LOG_WARN, buff);
                }
                snprintf(buff,sizeof(buff), "[refres_dsm.c][broadcast] Connexion échouée vers %s\n", ip);
                Log(LOG_ERR,buff);
                break;
            }
            if (src != CDSM_SEND_OK) {
                all_ok = 0;
                peer_ok = 0;
                snprintf(buff,sizeof(buff),"[refres_dsm.c][broadcast] envoi SHM erreur (fragment %zu/%zu)", f + 1, nfrag);
                Log(LOG_ERR,buff);
                break;
            }
        }
        OPENSSL_cleanse(session, sizeof(session));
        if (peer_ok) {
            /* Réussite → réinitialiser fail_count */
            cdsm_peers_record_success(ip);
            sent_ok++;
        }
    }
    if (sent_ok && inst) {
        __sync_fetch_and_add(&inst->stat_snapshots_sent, sent_ok);
        if (used_delta)
            __sync_fetch_and_add(&inst->stat_delta_sent, sent_ok);
    }
    if (!merge_mode && sent_ok > 0 && all_ok) {
        delta_base_commit(data, size, epoch, (uint32_t)crc, used_delta);
    } else {
        /* Un pair a rate la frame (ou mode merge) : prochaine diffusion en
           plein pour resynchroniser tout le monde. */
        delta_base_clear();
    }
    cdsm_free_fragments(frags, nfrag);
    if (local) free(local);
    pthread_mutex_unlock(&g_bcast_lock);
    free(local_peers);
}

// Fonction pour calculer le checksum CRC32
unsigned long calculate_crc32(const void *data, size_t length) {
    return crc32(0, (const unsigned char *)data, length);
}

void* update_dsm(void* arg) {
    cdsm_shm_info_t* shm_info = (cdsm_shm_info_t*) arg;

    unsigned long previous_crc = 0;
    while (!shm_info->stop_thread) {
        extern void cdsm_maybe_trigger_reelection();
        cdsm_maybe_trigger_reelection();
        /* Le CRC se lit sous verrou : sans lui l'application écrit pendant la
           lecture et current_crc ne décrit plus aucun état valide de la SHM.
           Verrou indisponible (ENOTRECOVERABLE) => on ne calcule rien et on ne
           diffuse rien ce tour : changed reste faux, la boucle continue de
           faire tourner le jeton et réessaiera au tour suivant. */
        int verrou_ok = (cdsm_shm_lock(shm_info) == 0);
        unsigned long current_crc = 0;
        if (verrou_ok) {
            current_crc = calculate_crc32(shm_info->shm_ptr, shm_info->shm_size);
            if (!previous_crc) previous_crc = current_crc;
            cdsm_shm_unlock(shm_info);
        }

        /* R-10 : si le CRC courant est celui du dernier snapshot distant
           appliqué, ce n'est pas une mutation locale : on réaligne la
           référence et on ne rediffuse pas (sinon chaque réception
           déclenche un broadcast en cascade et fait gonfler l'epoch). */
        int current_remote = 0;
        if (verrou_ok) {
            pthread_mutex_lock(&shm_info->lock);
            if (shm_info->remote_crc_valid && shm_info->remote_crc == current_crc) {
                current_remote = 1;
                shm_info->remote_crc_valid = 0;
            }
            pthread_mutex_unlock(&shm_info->lock);
            if (current_remote) {
                __sync_fetch_and_add(&shm_info->stat_echo_skipped, 1);
                previous_crc = current_crc;
            }
        }

        int changed = verrou_ok && !current_remote && (current_crc != previous_crc);
        /*if (changed) {
            printf("Changement détecté dans la mémoire partagée !\n");
            if (shm_info->shm_size > 0) {
                printf("Nouveau contenu : ");
                unsigned char *p = (unsigned char*)shm_info->shm_ptr;
                size_t dump_len = shm_info->shm_size < 64 ? shm_info->shm_size : 64;
                for (size_t i = 0; i < dump_len; ++i) printf("%02x ", p[i]);
                if (dump_len < shm_info->shm_size) printf("...");
                printf("\n");
            }
        }*/

        if (!cdsm_global_stop) {
            CDSM_GLOBALS_RDLOCK();
            int cur_count = cdsm_peer_count;
            CDSM_GLOBALS_RDUNLOCK();

            if (cur_count > 1) {
                wait_for_jeton(); // circulation régulière
                if (!cdsm_global_stop) {
                    // Si première mutation utile, enqueuer tous les pairs non encore initialisés
                    if (changed && !shm_info->initial_populate_done) {
                        int shm_non_vide = 0;
                        unsigned char *p = (unsigned char*)shm_info->shm_ptr;
                        for (size_t bi=0; bi < shm_info->shm_size; ++bi) { if (p[bi] != 0) { shm_non_vide = 1; break; } }

                        int n_init = 0;
                        cdsm_peer_t *snap = cdsm_peers_snapshot(&n_init);
                        if (shm_non_vide && snap && n_init > 1) {
                            char *local = find_local_ip_in_network_cidr(cidr);
                            for (int i=0;i<n_init;i++) {
                                if (local && strcmp(snap[i].ip, local)==0) continue;
                                cdsm_enqueue_pending_init(snap[i].ip);
                            }
                            if (local) free(local);
                            shm_info->initial_populate_done = 1;
                        }
                        free(snap);
                    }
                    // Flush des initialisations en attente avant éventuelle diffusion de changement
                    cdsm_flush_pending_init();
                    if (changed) {
                        /* Copie cohérente sous sémaphore AVANT diffusion.
                           On ne compresse pas directement shm_ptr : l'application
                           écrit pendant que zlib lit, ce qui produit une image
                           déchirée (mi-ancien, mi-nouveau) partiée vers les
                           pairs. Le CRC32 de contrôle ne protège pas contre ça :
                           il est calculé puis le contenu peut changer avant
                           l'envoi. cdsm_flush_pending_init() fait déjà ainsi. */
                        void *snapshot = malloc(shm_info->shm_size);
                        int copie_ok = 0;
                        if (snapshot) {
                            if (cdsm_shm_lock(shm_info) == 0) {
                                memcpy(snapshot, shm_info->shm_ptr, shm_info->shm_size);
                                cdsm_shm_unlock(shm_info);
                                copie_ok = 1;
                            } else {
                                snprintf(buff,sizeof(buff),
                                         "[refresh_dsm.c][update_dsm] Verrou SHM indisponible — diffusion ignoree, reessai au tour suivant\n");
                                Log(LOG_ERR,buff);
                            }
                            if (copie_ok) {
                                /* R-10 : décider sur le CRC de l'image
                                   effectivement copiée, pas sur celui lu au
                                   début du tour. Un snapshot distant peut
                                   être appliqué pendant wait_for_jeton() :
                                   sans cette vérification, sa copie serait
                                   rediffusée comme mutation locale. */
                                unsigned long snapshot_crc = calculate_crc32(snapshot, shm_info->shm_size);
                                int snapshot_remote = 0;
                                unsigned long long new_epoch = 0;
                                pthread_mutex_lock(&shm_info->lock);
                                if (shm_info->remote_crc_valid && shm_info->remote_crc == snapshot_crc) {
                                    snapshot_remote = 1;
                                    shm_info->remote_crc_valid = 0;
                                } else {
                                    shm_info->shm_epoch++;
                                    shm_info->shm_initialized = 1;
                                    new_epoch = shm_info->shm_epoch;
                                }
                                pthread_mutex_unlock(&shm_info->lock);

                                if (snapshot_remote) {
                                    /* État déjà reçu : pas de diffusion. */
                                    __sync_fetch_and_add(&shm_info->stat_echo_skipped, 1);
                                    snprintf(buff,sizeof(buff),"[refresh_dsm.c][update_dsm] Etat distant applique — pas de re-diffusion (epoch=%llu, crc=0x%08lx)\n", (unsigned long long)cdsm_get_epoch(), snapshot_crc);
                                    Log(LOG_INFO,buff);
                                    previous_crc = snapshot_crc;
                                } else {
                                    broadcast_shm_to_cluster(shm_info, snapshot, shm_info->shm_size, new_epoch);
                                    previous_crc = snapshot_crc;
                                }
                            }
                            free(snapshot);
                        } else {
                            snprintf(buff,sizeof(buff),
                                     "[refresh_dsm.c][update_dsm] Allocation snapshot impossible (%zu octets) — diffusion ignoree\n",
                                     shm_info->shm_size);
                            Log(LOG_ERR,buff);
                        }
                        /* previous_crc est avancé dans le bloc ci-dessus, sur
                           le CRC de l'image copiée. En cas d'échec de copie,
                           il ne bouge pas : le tour suivant rediffusera. */
                    }
                    release_jeton();
                }
            } else if (changed) {
                /* Seul dans le cluster */
                pthread_mutex_lock(&shm_info->lock);
                shm_info->shm_epoch++;
                if (!shm_info->shm_initialized) shm_info->shm_initialized = 1;
                pthread_mutex_unlock(&shm_info->lock);
                previous_crc = current_crc;
            }
        }

        usleep(100000); // 100 ms
    }

    return NULL;
}


