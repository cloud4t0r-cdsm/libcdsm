#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include "cdsm_common.h"
#include "cdsm_proto.h"
#include "cdsm_delta.h"
#include "cdsm_sessions.h"
#include <time.h>
#include <openssl/crypto.h>
extern int establish_connection(connection_info_t* , const char* , int );
extern void Log(unsigned short int mode,char *message);
extern cdsm_shm_info_t* cdsm_init(const char *, const char *, int, size_t );
extern cdsm_shm_info_t* cdsm_current_instance;

// Accès global à la structure partagée pour flush init (exposé via prototypes existants)
extern char *find_local_ip_in_network_cidr(const char *);
/* Verrou de la SHM : robuste au crash (D-5), remplace sem_wait/sem_post. */
extern int cdsm_shm_lock(cdsm_shm_info_t *);
extern int cdsm_shm_unlock(cdsm_shm_info_t *);

// Variables globales
extern int has_jeton;
extern const char *cidr;
extern const char *token;
extern char *find_local_ip_in_network_cidr(const char *);
static __thread char buff[4096]; /* buffer de Logging thread-local */
/* Les compteurs d'échec d'envoi du jeton sont portés par cdsm_peer_t.token_fail_count
   (voir peers.c) : plus de tableau parallèle à open_ips à désynchroniser. */
time_t cdsm_last_token_sent = 0;
time_t cdsm_last_token_recv = 0;
int cdsm_relection_in_progress = 0;

// Enqueue d'une IP à initialiser
static int ip_already_pending(cdsm_shm_info_t *inst, const char *ip) {
    for (int i=0;i<inst->pending_init_count;i++)
        if (strcmp(inst->pending_init[i], ip)==0) return 1;
    return 0;
}

/* Ajoute une IP (déjà allouée, ownership transféré) à la file.
   Suppose inst->lock détenu. Retourne 1 si ajoutée, 0 sinon (doublon/échec). */
static int append_owned_locked(cdsm_shm_info_t *inst, char *ip_owned) {
    if (ip_already_pending(inst, ip_owned)) return 0;
    if (inst->pending_init_count == inst->pending_init_capacity) {
        int newcap = inst->pending_init_capacity ? inst->pending_init_capacity*2 : 4;
        char **n = realloc(inst->pending_init, newcap * sizeof(char*));
        if (!n) return 0;
        inst->pending_init = n; inst->pending_init_capacity = newcap;
    }
    inst->pending_init[inst->pending_init_count++] = ip_owned;
    return 1;
}

void cdsm_enqueue_pending_init(const char *ip) {
    cdsm_shm_info_t *inst = cdsm_current_instance; if (!inst || !ip) return;
    char *dup = strdup(ip);
    if (!dup) return;
    pthread_mutex_lock(&inst->lock);
    int added = append_owned_locked(inst, dup);
    int total = inst->pending_init_count;
    pthread_mutex_unlock(&inst->lock);
    if (added) {
        snprintf(buff,sizeof(buff),"[jeton.c][init-queue] Ajout %s (total=%d)\n", ip, total);
        Log(LOG_INFO,buff);
    } else {
        free(dup); /* doublon ou échec d'agrandissement */
    }
}

void cdsm_flush_pending_init() {
    cdsm_shm_info_t *inst = cdsm_current_instance; if (!inst) return;

    /* Éligibilité: détenir le jeton et avoir au moins un pair. */
    CDSM_GLOBALS_RDLOCK();
    int local_has_jeton = has_jeton;
    int local_count = cdsm_peer_count;
    CDSM_GLOBALS_RDUNLOCK();
    if (!local_has_jeton || local_count <= 1) return;

    /* 1) Drainer la file sous verrou (transfert d'ownership) + lire l'epoch.
          On ne conserve PAS inst->lock pendant les I/O réseau. */
    pthread_mutex_lock(&inst->lock);
    int n = inst->pending_init_count;
    if (n == 0) { pthread_mutex_unlock(&inst->lock); return; }
    char **targets = malloc((size_t)n * sizeof(char*));
    if (!targets) { pthread_mutex_unlock(&inst->lock); return; }
    for (int i=0;i<n;i++) targets[i] = inst->pending_init[i];
    inst->pending_init_count = 0;
    unsigned long long epoch = inst->shm_epoch;
    pthread_mutex_unlock(&inst->lock);

    /* 2) Snapshot SHM sous verrou (hors inst->lock) */
    void *copy = malloc(inst->shm_size);
    int shm_non_vide = 0;
    if (copy) {
        if (cdsm_shm_lock(inst) == 0) {
            memcpy(copy, inst->shm_ptr, inst->shm_size);
            cdsm_shm_unlock(inst);
            for (size_t bi=0; bi < inst->shm_size; ++bi) {
                if (((unsigned char*)copy)[bi] != 0) { shm_non_vide = 1; break; }
            }
        } else {
            /* Pas de copie sans protection : ce snapshot part chez les pairs
               comme état de référence. On n'envoie rien — obuf reste NULL et le
               chemin « frame indisponible » remet les cibles en file, donc la
               diffusion est reprise au tour suivant au lieu d'être perdue. */
            free(copy);
            copy = NULL;
        }
    }
    int sending_empty = (!shm_non_vide);

    /* 3) Payload interne plein (proto v8 : kind=0 + SHM), puis compression
       UNE fois ; le chiffrement est refait par destinataire avec sa clé de
       session (proto v6, forward secrecy). */
    unsigned char *inner = NULL;
    if (copy && inst->shm_size <= SIZE_MAX - 1u) {
        inner = malloc(inst->shm_size + 1u);
        if (inner) {
            inner[0] = CDSM_PAYLOAD_FULL;
            memcpy(inner + 1, copy, inst->shm_size);
        }
    }
    free(copy);
    unsigned char *comp = NULL;
    size_t comp_len = 0;
    if (inner) comp = cdsm_compress(inner, inst->shm_size + 1u, &comp_len);
    free(inner);
    unsigned char aad[CDSM_AAD_SIZE];
    cdsm_build_aad(aad, (uint64_t)epoch, (uint32_t)inst->shm_size);

    /* 4) Envoi à chaque cible SANS détenir inst->lock; collecte des échecs. */
    char *local = find_local_ip_in_network_cidr(cidr);
    char **failures = malloc((size_t)n * sizeof(char*));
    int fail_cnt = 0;
    for (int i=0;i<n;i++) {
        char *ip = targets[i];
        if (local && strcmp(local, ip)==0) { free(ip); continue; } /* ne pas s'initialiser soi-même */
        if (!comp) { /* frame indisponible -> retenter plus tard */
            if (failures) failures[fail_cnt++] = ip; else free(ip);
            continue;
        }

        unsigned char session[32], key[32], iv[CDSM_AES_GCM_IV_SIZE], nonce[CDSM_NONCE_WIRE_SIZE];
        if (cdsm_sessions_current(ip, session) != 0) {
            /* Pas de session (démarrage, redémarrage, expiration) : on remet
               la cible en file, le prochain scan rétablit la clé. */
            __sync_fetch_and_add(&inst->stat_frames_no_session, 1);
            if (failures) failures[fail_cnt++] = ip; else free(ip);
            continue;
        }
        size_t cipher_len = 0;
        unsigned char *cipher = NULL;
        if (cdsm_generate_nonce(nonce) == 0 &&
            cdsm_derive_frame_key(session, nonce, CDSM_NONCE_WIRE_SIZE, key) == 0 &&
            cdsm_derive_frame_iv(session, nonce, CDSM_NONCE_WIRE_SIZE, iv) == 0) {
            cipher = cdsm_encrypt(comp, comp_len, &cipher_len, key, iv, aad, sizeof(aad));
        }
        OPENSSL_cleanse(session, sizeof(session));
        OPENSSL_cleanse(key, sizeof(key));
        if (!cipher) {
            if (failures) failures[fail_cnt++] = ip; else free(ip);
            continue;
        }

        size_t header = sizeof(unsigned long long) + sizeof(uint32_t) + sizeof(uint32_t) + CDSM_NONCE_WIRE_SIZE;
        size_t total = header + cipher_len;
        unsigned char *obuf = malloc(total);
        if (!obuf) { free(cipher); if (failures) failures[fail_cnt++] = ip; else free(ip); continue; }
        unsigned char *w = obuf;
        uint32_t orig_size32 = (uint32_t)inst->shm_size;
        uint32_t cipher_size32 = (uint32_t)cipher_len;
        cdsm_put_le64(w, (uint64_t)epoch); w += sizeof(unsigned long long);
        cdsm_put_le32(w, orig_size32); w += sizeof(uint32_t);
        cdsm_put_le32(w, cipher_size32); w += sizeof(uint32_t);
        memcpy(w, nonce, CDSM_NONCE_WIRE_SIZE); w += CDSM_NONCE_WIRE_SIZE;
        memcpy(w, cipher, cipher_len);
        free(cipher);

        connection_info_t ci;
        if (establish_connection(&ci, ip, port) != 0) {
            snprintf(buff,sizeof(buff), "[jeton.c][init-queue] Connexion échouée vers %s (sera retentée)\n", ip);
            Log(LOG_ERR,buff);
            free(obuf);
            if (failures) failures[fail_cnt++] = ip; else free(ip);
            continue;
        }
        if (cdsm_send_block(ci.sockfd, obuf, total) == 0) {
            __sync_fetch_and_add(&inst->stat_snapshots_sent, 1);
            if (sending_empty)
                snprintf(buff,sizeof(buff),"[jeton.c][init-queue] Snapshot vide envoyé à %s (epoch=%llu, chiffré=%zu, gcm=ok)\n", ip, (unsigned long long)epoch, cipher_len);
            else
                snprintf(buff,sizeof(buff),"[jeton.c][init-queue] SHM envoyée à %s (epoch=%llu, orig=%zu, chiffré=%zu, gcm=ok)\n", ip, (unsigned long long)epoch, inst->shm_size, cipher_len);
            Log(LOG_INFO,buff);
            free(ip);
        } else {
            snprintf(buff,sizeof(buff),"[jeton.c][init-queue] Envoi SHM échoué vers %s [%s] (sera retenté)\n", ip, strerror(errno));
            Log(LOG_ERR,buff);
            if (failures) failures[fail_cnt++] = ip; else free(ip);
        }
        free(obuf);
        close(ci.sockfd);
    }
    free(comp);
    if (local) free(local);
    free(targets);


    /* 5) Ré-enfiler les échecs sous verrou (ownership transféré). */
    if (failures) {
        if (fail_cnt > 0) {
            pthread_mutex_lock(&inst->lock);
            for (int i=0;i<fail_cnt;i++) {
                if (!append_owned_locked(inst, failures[i])) free(failures[i]);
            }
            pthread_mutex_unlock(&inst->lock);
        }
        free(failures);
    }
}




static int find_local_index() {
    /* Appelé sous CDSM_GLOBALS_RDLOCK ou WRLOCK */
    if (cdsm_peer_count == 0) return -1;
    char *local = find_local_ip_in_network_cidr(cidr);
    if (!local) return -1;
    for (int i=0;i<cdsm_peer_count;i++) {
        if (strcmp(cdsm_peers[i].ip, local)==0) { free(local); return i; }
    }
    free(local);
    return -1;
}

// Fonction pour attendre la réception du jeton
static int elect_initial_token_holder() {
    CDSM_GLOBALS_RDLOCK();
    if (cdsm_peer_count <= 1) {
        int n = cdsm_peer_count;
        CDSM_GLOBALS_RDUNLOCK();
        CDSM_GLOBALS_WRLOCK();
        has_jeton = 1;
        CDSM_GLOBALS_WRUNLOCK();
        snprintf(buff,sizeof(buff),"[jeton.c] Aucun/unique noeud détecté (count=%d) -> possession immédiate du jeton\n", n);
	Log(LOG_INFO,buff);
        return 1;
    }
    char *local = find_local_ip_in_network_cidr(cidr);
    if (!local) { CDSM_GLOBALS_RDUNLOCK(); return 0; }
    const char *min_ip = cdsm_peers[0].ip;   /* table triée par IP */
    int is_min = (strcmp(local, min_ip)==0);
    CDSM_GLOBALS_RDUNLOCK();

    if (is_min) {
        CDSM_GLOBALS_WRLOCK();
        if (!has_jeton) {
            has_jeton = 1;
            snprintf(buff,sizeof(buff),"[jeton.c] Élu détenteur initial (IP minimale %s)\n", local);
	    Log(LOG_INFO,buff);
        }
        CDSM_GLOBALS_WRUNLOCK();
        free(local);
        return 1;
    }
    free(local);
    return 0;
}

// Attente passive tant que le listener n'a pas attribué le jeton
static void wait_passive_for_token() {
    CDSM_GLOBALS_RDLOCK();
    int got_it = has_jeton;
    CDSM_GLOBALS_RDUNLOCK();
    if (got_it) return;
    int ticks = 0;
    while (!cdsm_global_stop) {
        CDSM_GLOBALS_RDLOCK();
        got_it = has_jeton;
        CDSM_GLOBALS_RDUNLOCK();
        if (got_it) break;
        /* R-3 : ré-évaluer l'élection périodiquement (1 s). Sans cela, un
           nœud non minimal bloqué ici ne voit jamais la mort du détenteur :
           le scan peut le promouvoir IP minimale, mais il ne rappelle plus
           elect_initial_token_holder() et le cluster reste figé. */
        if (++ticks >= 20) { /* 20 x 50 ms = 1 s */
            ticks = 0;
            if (elect_initial_token_holder()) break;
        }
        usleep(50000); // 50ms
    }
}

// Thread listener permanent pour le jeton (port = base + 2)

/* Prépare le socket d'écoute du jeton. Retourne le fd, ou -1.
   `verbose` : journaliser la cause de l'échec (1re tentative seulement, pour
   ne pas noyer le log toutes les secondes).

   Le listener se lie sur l'IP locale du cluster, comme ceux des données
   (refresh_shm.c) et du handshake (D-1), et non sur INADDR_ANY. Sur un CIDR
   loopback, INADDR_ANY faisait répondre le port+2 sur toutes les alias de la
   machine — 127.0.0.0/8 compris. L'HMAC du frame borne le risque (il faut le
   secret pour se faire reconnaître le jeton), mais rien ne justifie d'exposer
   ce port ailleurs que sur l'adresse du cluster.
   Les erreurs partent dans Log() et non plus en perror/stdio : ce thread
   tourne dans le démon de l'appelant, dont stderr n'est pas forcément un
   terminal — un échec muet condamnait le jeton sans laisser de trace. */
static int open_token_listener(int verbose) {
    int sockfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sockfd == -1) {
        if (verbose) {
            snprintf(buff,sizeof(buff),"[jeton.c][listener] Erreur socket [%s]", strerror(errno));
            Log(LOG_ERR,buff);
        }
        return -1;
    }
    int opt = 1; setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr; memset(&addr,0,sizeof(addr));
    addr.sin_family = AF_INET; addr.sin_port = htons(port + 2);
    /* cidr peut être NULL (thread lancé hors cdsm_init, cf. tests) :
       find_local_ip_in_network_cidr ne teste pas NULL et partirait en
       strncpy(dst, NULL) -> SEGV. */
    char *local_ip = cidr ? find_local_ip_in_network_cidr(cidr) : NULL;
    if (!local_ip) {
        if (verbose) {
            snprintf(buff,sizeof(buff),"[jeton.c][listener] Aucune IP locale dans le CIDR %s — listener jeton non demarre",
                     cidr ? cidr : "(null)");
            Log(LOG_ERR,buff);
        }
        close(sockfd);
        return -1;
    }
    char bind_ip[INET_ADDRSTRLEN];
    snprintf(bind_ip,sizeof(bind_ip),"%s",local_ip);
    int conv = inet_pton(AF_INET, local_ip, &addr.sin_addr);
    if (conv != 1) {
        if (verbose) {
            snprintf(buff,sizeof(buff),"[jeton.c][listener] IP locale illisible (%s) [%s]", local_ip, strerror(errno));
            Log(LOG_ERR,buff);
        }
        free(local_ip);
        close(sockfd);
        return -1;
    }
    free(local_ip);

    if (bind(sockfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        if (verbose) {
            snprintf(buff,sizeof(buff),"[jeton.c][listener] Erreur bind sur %s:%d [%s]",
                     bind_ip, port + 2, strerror(errno));
            Log(LOG_ERR,buff);
        }
        close(sockfd);
        return -1;
    }
    if (listen(sockfd, 16) < 0) {
        if (verbose) {
            snprintf(buff,sizeof(buff),"[jeton.c][listener] Erreur listen [%s]", strerror(errno));
            Log(LOG_ERR,buff);
        }
        close(sockfd);
        return -1;
    }
    snprintf(buff,sizeof(buff),"[jeton.c][listener] Écoute jeton prête sur %s:%d (IP locale, pas INADDR_ANY).\n",
             bind_ip, port + 2);
    Log(LOG_INFO,buff);
    return sockfd;
}

void* token_listener_thread(void *arg) {
    cdsm_shm_info_t *shm_info = (cdsm_shm_info_t*)arg;
    /* Un listener jeton mort en silence gèle la circulation du jeton pour tout
       le cluster : aucun nœud ne devient détenteur, plus aucune initialisation
       de nouveau pair. Le bind peut échouer là où INADDR_ANY réussissait
       (interface pas encore levée, IP retirée), donc on réessaie — même
       discipline que open_handshake_listener() et ensure_listener(). */
    int sockfd = -1, tentative = 0;
    while (sockfd < 0) {
        if (cdsm_global_stop || shm_info->stop_thread) return NULL;
        sockfd = open_token_listener(tentative == 0);
        tentative++;
        if (sockfd < 0) {
            if (tentative % 60 == 0) {
                /* Rythme : 1 ligne/minute, pas 1 ligne/seconde. */
                snprintf(buff,sizeof(buff),"[jeton.c][listener] Ecoute jeton toujours impossible apres %d tentatives (CIDR %s, port %d)",
                         tentative, cidr ? cidr : "(null)", port + 2);
                Log(LOG_ERR,buff);
            }
            /* cdsm_cleanup() fait pthread_join sur ce thread : on dort par
               petites tranches pour que l'arret reste reactionnel meme quand
               le bind echoue en boucle. */
            for (int k = 0; k < 10 && !cdsm_global_stop && !shm_info->stop_thread; k++)
                usleep(100000); /* 100 ms x 10 = 1 s */
        }
    }
    shm_info->token_listener_fd = sockfd;
    while (!cdsm_global_stop && !shm_info->stop_thread) {
        fd_set rfds; FD_ZERO(&rfds); FD_SET(sockfd, &rfds);
        struct timeval tv; tv.tv_sec = 1; tv.tv_usec = 0;
        int sel = select(sockfd+1, &rfds, NULL, NULL, &tv);
        if (sel <= 0) continue; // timeout/interruption
        struct sockaddr_in caddr; socklen_t clen=sizeof(caddr);
        int cfd = accept(sockfd, (struct sockaddr*)&caddr, &clen);
        if (cfd < 0) {
            if (errno==EINTR) continue;
            snprintf(buff,sizeof(buff),"[jeton.c][listener] Erreur accept [%s]", strerror(errno));
            Log(LOG_ERR,buff);
            continue;
        }
        /* R-21 : pas de fuite du fd accepté dans un exec. */
        int cfd_flags = fcntl(cfd, F_GETFD);
        if (cfd_flags >= 0) (void)fcntl(cfd, F_SETFD, cfd_flags | FD_CLOEXEC);
        /* Timeout de lecture borne : ce listener est un thread UNIQUE. Une
           connexion qui se connecte puis se tait immobiliserait le read()
           pour toujours et gelerait la circulation du jeton dans tout le
           cluster (mesure identique a celle du listener de handshake).
           Oracle : tests/unit/test_token_listener. */
        struct timeval rtv; rtv.tv_sec = 2; rtv.tv_usec = 0;
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
        char buffer[1 + CDSM_NONCE_WIRE_SIZE + CDSM_TOKEN_TAG_SIZE];
        ssize_t rd_total = 0;
        while (rd_total < (ssize_t) sizeof(buffer)) {
            ssize_t r = read(cfd, buffer + rd_total, sizeof(buffer) - (size_t) rd_total);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) { rd_total = -1; break; }   /* timeout (EAGAIN)/EOF/erreur */
            rd_total += r;
        }
        if (rd_total == (ssize_t) sizeof(buffer) && buffer[0] == '1') {
            unsigned char tag_recv[CDSM_TOKEN_TAG_SIZE];
            memcpy(tag_recv, buffer + 1 + CDSM_NONCE_WIRE_SIZE, CDSM_TOKEN_TAG_SIZE);
            /* Proto v6 : le canal jeton a sa propre sous-clé (D-13). */
            const unsigned char *sec = cdsm_keys.token;
            unsigned char tag_calc[CDSM_TOKEN_TAG_SIZE];
            if (cdsm_hmac_tag((const unsigned char *) buffer + 1, CDSM_NONCE_WIRE_SIZE, sec, sizeof(cdsm_keys.token), tag_calc) != 0 ||
                CRYPTO_memcmp(tag_recv, tag_calc, CDSM_TOKEN_TAG_SIZE) != 0) {
                memset(tag_recv, 0, sizeof(tag_recv));
                memset(tag_calc, 0, sizeof(tag_calc));
                close(cfd);
                continue;
            }
            memset(tag_recv, 0, sizeof(tag_recv));
            memset(tag_calc, 0, sizeof(tag_calc));
            CDSM_GLOBALS_WRLOCK();
            has_jeton = 1;
            CDSM_GLOBALS_WRUNLOCK();
            cdsm_last_token_recv = time(NULL);
            /*printf("Jeton reçu !\n");*/
        }
        close(cfd);
    }
    close(sockfd);
    shm_info->token_listener_fd = -1;
    return NULL;
}

void wait_for_jeton() {
    if (elect_initial_token_holder()) return;
    wait_passive_for_token();
}

// Fonction pour envoyer le jeton au prochain nœud de l'anneau
void release_jeton() {
    CDSM_GLOBALS_RDLOCK();
    if (cdsm_peer_count <= 1) {
        CDSM_GLOBALS_RDUNLOCK();
        CDSM_GLOBALS_WRLOCK();
        has_jeton = 1;
        CDSM_GLOBALS_WRUNLOCK();
        return;
    }
    int my_index = find_local_index();
    /* Copie de la table sous rdlock : I/O réseau hors verrou. */
    int local_count = cdsm_peer_count;
    cdsm_peer_t *peers_copy = malloc((size_t)local_count * sizeof(cdsm_peer_t));
    if (!peers_copy) {
        CDSM_GLOBALS_RDUNLOCK();
        snprintf(buff,sizeof(buff),"[jeton.c] Allocation copie table pairs impossible\n");
        Log(LOG_ERR,buff);
        return;
    }
    memcpy(peers_copy, cdsm_peers, (size_t)local_count * sizeof(cdsm_peer_t));
    CDSM_GLOBALS_RDUNLOCK();

    /* R-3 : si l'IP locale n'est pas dans la table (scan raté, interface
       changeante), l'anneau ne peut pas être parcouru depuis notre index.
       Plutôt que de garder le jeton indéfiniment, on propose le jeton à TOUS
       les pairs en partant de l'index 0 (next = -1 ci-dessous). Le jeton
       n'est conservé que si aucun pair ne répond. */
    if (my_index < 0) {
        snprintf(buff,sizeof(buff), "[jeton.c] IP locale absente de la table des pairs — le jeton sera propose a tous les pairs\n");
        Log(LOG_WARN,buff);
    }

    int attempts = 0;
    int next = my_index;
    int skipped_bad = 0;
    const int max_attempts = local_count;
    char *local_ip = cidr ? find_local_ip_in_network_cidr(cidr) : NULL;
    while (attempts < max_attempts) {
        next = (next + 1) % local_count;
        if (next == my_index) {
            CDSM_GLOBALS_WRLOCK();
            has_jeton = 1;
            CDSM_GLOBALS_WRUNLOCK();
            goto cleanup_release;
        }
        const char *next_ip = peers_copy[next].ip;
        /* R-26 : ne pas re-solliciter un pair dont les passages de jeton
           échouent de façon répétée. Le scan remet le compteur à zéro dès
           qu'il revoit le pair (handshake valide). */
        if (peers_copy[next].token_fail_count >= CDSM_IP_PURGE_THRESHOLD) {
            skipped_bad++;
            attempts++;
            continue;
        }
        /* Le repli my_index < 0 ne doit pas renvoyer le jeton à soi-même. */
        if (local_ip && strcmp(next_ip, local_ip) == 0) {
            attempts++;
            continue;
        }
        /* R-26 : connect non bloquant borné par CDSM_CONNECT_TIMEOUT_MS,
           au lieu d'un connect bloquant avec SO_SNDTIMEO. Un pair mort ne
           doit pas immobiliser la rotation. */
        connection_info_t ci;
        if (establish_connection(&ci, next_ip, port + 2) != 0) {
            int tf = cdsm_peers_record_token_failure(next_ip);
            snprintf(buff,sizeof(buff),"[jeton.c] Echec connexion jeton vers %s (%d echecs consecutifs)\n",
                     next_ip, tf);
            Log(LOG_ERR,buff);
            attempts++; continue;
        }
        int sockfd = ci.sockfd;
        /* Protocole v5 : '1' || nonce[16] || HMAC-SHA256(secret_etire, nonce) tronque sur 16 octets */
        unsigned char nonce[CDSM_NONCE_WIRE_SIZE];
        if (cdsm_generate_nonce(nonce) != 0) {
            close(sockfd); attempts++; continue;
        }
        unsigned char tag[CDSM_TOKEN_TAG_SIZE];
        /* Proto v6 : sous-clé dédiée au canal jeton (D-13). */
        if (cdsm_hmac_tag(nonce, sizeof(nonce), cdsm_keys.token, sizeof(cdsm_keys.token), tag) != 0) {
            close(sockfd); attempts++; continue;
        }
        char buffer[1 + CDSM_NONCE_WIRE_SIZE + CDSM_TOKEN_TAG_SIZE];
        buffer[0] = '1';
        memcpy(buffer + 1, nonce, CDSM_NONCE_WIRE_SIZE);
        memcpy(buffer + 1 + CDSM_NONCE_WIRE_SIZE, tag, CDSM_TOKEN_TAG_SIZE);
        memset(nonce, 0, sizeof(nonce));
        memset(tag, 0, sizeof(tag));
        if (send(sockfd, buffer, sizeof(buffer), MSG_NOSIGNAL) == (ssize_t) sizeof(buffer)) {
            CDSM_GLOBALS_WRLOCK();
            has_jeton = 0;
            CDSM_GLOBALS_WRUNLOCK();
            cdsm_peers_record_token_success(next_ip);
            cdsm_last_token_sent = time(NULL);
            close(sockfd);
            goto cleanup_release;
        } else {
            int send_errno = errno;
            int tf = cdsm_peers_record_token_failure(next_ip);
            snprintf(buff,sizeof(buff),"[jeton.c] Echec envoi jeton vers %s [%s] (%d echecs consecutifs)\n",
                     next_ip, strerror(send_errno), tf);
            Log(LOG_ERR,buff);
            close(sockfd); attempts++; continue;
        }
    }
    /* Si on arrive ici, personne n'a pris le jeton -> on le conserve */
    if (skipped_bad > 0) {
        snprintf(buff,sizeof(buff),"[jeton.c] Aucun pair joignable (ou tous en backoff, %d ignores) — jeton conserve\n", skipped_bad);
        Log(LOG_WARN,buff);
    }
    CDSM_GLOBALS_WRLOCK();
    has_jeton = 1;
    CDSM_GLOBALS_WRUNLOCK();

cleanup_release:
    if (local_ip) free(local_ip);
    free(peers_copy);
}

/* Ré-élection simple: si plus de rotation depuis trop longtemps, IP minimale reprend le jeton */
void cdsm_maybe_trigger_reelection() {
    if (cdsm_relection_in_progress) return;
    time_t now = time(NULL);
    const int TIMEOUT_ROTATION = 10;

    CDSM_GLOBALS_RDLOCK();
    int got_it = has_jeton;
    CDSM_GLOBALS_RDUNLOCK();
    if (got_it) return;

    if (cdsm_last_token_recv == 0) return;
    if ((now - cdsm_last_token_recv) > TIMEOUT_ROTATION) {
        char *local = find_local_ip_in_network_cidr(cidr);
        /* Copier l'IP minimale SOUS le verrou de lecture : apres le unlock,
           le thread de scan peut remplacer la table (cdsm_peers_replace_locked
           fait free(cdsm_peers)) et min_ip devient un pointeur pendule. La
           lire apres le unlock etait un use-after-free — reproduit sous ASan
           (lecture jetons.c vs free peers.c), voir tests/unit/test_peers_race.c. */
        int should_elect = 0;
        char min_copy[16] = "";
        CDSM_GLOBALS_RDLOCK();
        const char *min_ip = (cdsm_peer_count > 0) ? cdsm_peers[0].ip : NULL;
        if (local && min_ip && strcmp(local, min_ip) == 0) {
            should_elect = 1;
            snprintf(min_copy, sizeof(min_copy), "%s", min_ip);
        }
        CDSM_GLOBALS_RDUNLOCK();

        if (should_elect) {
            cdsm_relection_in_progress = 1;
            CDSM_GLOBALS_WRLOCK();
            has_jeton = 1;
            CDSM_GLOBALS_WRUNLOCK();
            snprintf(buff,sizeof(buff), "[jeton.c] Re-election: absence de rotation depuis %lds, IP minimale %s reprend le jeton\n", (long)(now - cdsm_last_token_recv), min_copy);
	    Log(LOG_ERR,buff);
            cdsm_relection_in_progress = 0;
        }
        if (local) free(local);
    }
}

