#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <openssl/sha.h>
#include <openssl/crypto.h>
#include <openssl/opensslv.h>
#include <openssl/evp.h>
#include "cdsm_common.h"
#include "cdsm_crypto.h"
#include "cdsm_proto.h"
#include "cdsm_sessions.h"

extern const char *token;
extern int port; /* port de base cluster (données). Handshake utilise port+1 */
extern void Log(unsigned short int mode,char *message);
/* IP locale du CIDR : c'est sur elle que le listener s'écoute (cf. D-1). */
extern char *find_local_ip_in_network_cidr(const char *);
static __thread char buff[4096]; /* buffer de Logging thread-local */

/* Écriture complète sur socket.
   MSG_NOSIGNAL : le client du handshake peut se déconnecter entre notre accept()
   et cette écriture (scan interrompu, pair arrêté). write() brut le tuerait par
   SIGPIPE et donc tuerait le nœud entier. */
static int write_exact(int fd, const void *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            if (w < 0 && (errno == EPIPE || errno == ECONNRESET)) errno = EPIPE;
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

/* Thread listener du handshake de decouverte (port+1).
 *
 * Protocole v6 : ECDHE-PSK — voir include/cdsm_proto.h pour le format exact.
 *   client -> serveur : [u32 version][32 eph_c][16 nonce_c][16 iid_c][32 tag_c]
 *   serveur -> client : [32 eph_s][16 iid_s][32 tag_s]
 *
 * Le token ne transite jamais en clair — et depuis D-13, sa dérivation brute
 * non plus : la preuve porte sur une sous-clé du secret étiré (Argon2id
 * depuis v7, 32 o).
 * Depuis v6, le serveur VÉRIFIE tag_c avant de répondre : un client sans PSK
 * n'obtient rien. Il n'y a donc plus d'oracle handshake pour les non-membres,
 * et la preuve est mutuelle.
 *
 * Le handshake dérive une clé de session éphémère X25519 (forward secrecy) :
 * la compromission ultérieure du token ne déchiffre pas les snapshots déjà
 * capturés. Le serveur stocke la session AVANT de répondre.
 *
 * D-13 (volet limite de débit) : chaque IP source dispose d'un quota fixe de
 * `CDSM_HS_RATE_MAX` tentatives par fenêtre de `CDSM_HS_RATE_WINDOW` secondes ;
 * au-delà, la connexion est acceptée puis fermée immédiatement, sans lire ni
 * répondre. Ce n'est PAS une défense contre un attaquant distribué — le quota
 * est par IP source, documenté comme tel (README).
 * Le listener est mono-thread : la table des quotas n'est accédée que par lui,
 * aucun verrou n'est nécessaire.
 * L'iid permet à un pair de détecter qu'un pair connu a redémarré (voir
 * cdsm_peers_replace_locked).
 *
 * D-1 : ce listener n'écoute QUE sur l'IP locale du cluster, jamais sur
 * INADDR_ANY (voir open_handshake_listener). Un bind INADDR_ANY répondait
 * sur toutes les adresses que la machine possède dans le CIDR — alias
 * d'interface, et surtout tout le 127.0.0.0/8 de lo quand le CIDR est un
 * préfixe loopback. Le scan sondait ces adresses, obtenait un handshake
 * valide et enregistrait le nœud comme son PROPRE pair : mesuré, 244
 * auto-enregistrements pour un nœud seul sur un /24 loopback. Le listener
 * de données (refresh_shm.c, ensure_listener) étant déjà lié sur l'IP
 * locale, on aligne les deux : la topologie découverte correspond enfin à
 * une topologie réellement joignable. */

/* ================================================================
 * Limite de débit du handshake de découverte (D-13, volet limite de débit)
 * ================================================================
 * Fenêtre fixe par IP source. Défaut : 6 réponses par 10 s (0,6/s), très
 * au-dessus du trafic légitime — un nœud sonde chaque pair une fois par scan
 * de 10 s — et assez bas pour rendre l'oracle en ligne non rentable. Le coût
 * de l'étirement Argon2id par candidat domine de toute façon. Surchargeable par
 * CDSM_HS_RATE_MAX (0 = désactivé) et CDSM_HS_RATE_WINDOW (secondes).
 *
 * Propriété assumée de la fenêtre fixe : l'attaquant peut consommer tout son
 * quota en rafale au début d'une fenêtre, puis attendre. Ce qui compte est le
 * nombre de réponses par fenêtre, pas leur lissage.
 */
#define CDSM_HS_RL_SLOTS          256   /* couvre un /24 de sources */
#define CDSM_HS_RL_MAX_DEFAULT    6
#define CDSM_HS_RL_WINDOW_DEFAULT 10

typedef struct {
    uint32_t addr;    /* IP source (ordre réseau), 0 = emplacement libre */
    uint64_t window;  /* numéro de fenêtre (secondes monotones / window_s) */
    unsigned count;   /* requêtes vues dans cette fenêtre */
} hs_rl_slot_t;

typedef struct {
    hs_rl_slot_t slot[CDSM_HS_RL_SLOTS];
    unsigned     max;      /* 0 = limite désactivée */
    unsigned     window_s; /* largeur de fenêtre, >= 1 */
} hs_rl_t;

static uint64_t hs_monotonic_s(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return (uint64_t)time(NULL);   /* repli : granularité 1 s */
    return (uint64_t)ts.tv_sec;
}

/* Horloge monotone en millisecondes : base des deadlines absolues de lecture
   (HS-1). Un repli sur time(NULL) borne la granularité à 1 s. */
static uint64_t hs_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return (uint64_t)time(NULL) * 1000ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000);
}

/* Entier non signé depuis l'environnement, borné à `max`.
   Valeur absente, non numérique ou négative -> `def`. */
static unsigned hs_env_uint(const char *name, unsigned def, unsigned max) {
    const char *v = getenv(name);
    if (!v || !*v) return def;
    char *end = NULL;
    long val = strtol(v, &end, 10);
    if (!end || *end != '\0' || val < 0) return def;
    if (val > (long)max) return max;
    return (unsigned)val;
}

/* Compte une tentative de `addr`. Retourne 1 si elle est autorisée, 0 si le
   quota de la fenêtre est épuisé. `*first_reject` passe à 1 au premier refus
   d'une IP dans la fenêtre (une seule ligne de log par IP et par fenêtre). */
static int hs_rl_allow(hs_rl_t *rl, uint32_t addr, uint64_t now_s, int *first_reject) {
    *first_reject = 0;
    if (rl->max == 0) return 1;              /* limite désactivée */
    uint64_t win = now_s / rl->window_s;
    hs_rl_slot_t *free_slot = NULL;
    hs_rl_slot_t *oldest = &rl->slot[0];
    for (int i = 0; i < CDSM_HS_RL_SLOTS; i++) {
        hs_rl_slot_t *s = &rl->slot[i];
        if (s->addr == addr) {
            if (s->window != win) { s->window = win; s->count = 0; }
            s->count++;
            if (s->count > rl->max) {
                *first_reject = (s->count == rl->max + 1);
                return 0;
            }
            return 1;
        }
        if (s->addr == 0 && !free_slot) free_slot = s;
        if (s->window < oldest->window) oldest = s;
    }
    /* Source inconnue : emplacement libre, sinon recyclage du plus ancien. */
    hs_rl_slot_t *s = free_slot ? free_slot : oldest;
    s->addr = addr;
    s->window = win;
    s->count = 1;
    return 1;
}

/* ================================================================
 * HS-1 : plusieurs requêtes en cours, deadline absolue par connexion
 * ================================================================
 * Le listener est mono-thread et ne bloque jamais sur un client : chaque
 * connexion admise occupe un emplacement, les octets sont lus non
 * bloquants au fil de `poll()`, et la deadline est fixée à l'accept().
 * Un client qui n'envoie qu'un octet de temps en temps ne peut plus
 * retenir le thread au-delà de cette deadline (auparavant SO_RCVTIMEO
 * était réarmé à chaque read() partiel). Les autres emplacements restent
 * servis pendant qu'un client lent est en cours, donc une seule IP source
 * ne peut pas monopoliser la découverte avec son quota.
 *
 * Capacité volontairement supérieure au quota par IP (6 par défaut) : une
 * seule IP ne peut pas remplir la table d'emplacements.
 */
#define CDSM_HS_MAX_CONN 16
#define CDSM_HS_READ_TIMEOUT_MS_DEFAULT 2000u

typedef struct {
    int fd;                          /* -1 = emplacement libre */
    struct sockaddr_in addr;         /* IP source, clé du quota et des sessions */
    unsigned char buf[CDSM_HS_CLIENT_SEND_SIZE];
    size_t got;
    uint64_t deadline_ms;            /* deadline absolue, jamais repoussée */
} hs_conn_t;

/* Traite une requête complète de 100 octets (version incluse) déjà reçue. */
static void hs_handle_complete(cdsm_shm_info_t *shm_info, int cfd,
                               const struct sockaddr_in *caddr,
                               const unsigned char req[CDSM_HS_CLIENT_SEND_SIZE]) {
    uint32_t net_ver;
    memcpy(&net_ver, req, sizeof(net_ver));
    if (ntohl(net_ver) != (uint32_t)CDSM_PROTO_VERSION) {
        /* Protocole incompatible : on ferme sans repondre, le client
           abandonnera. Evolution incompatible assumee (cf. README). */
        snprintf(buff, sizeof(buff),
                 "[handshaker.c] Protocole incompatible (recu v%u, attendu v%d) — rejet\n",
                 ntohl(net_ver), CDSM_PROTO_VERSION);
        Log(LOG_WARN, buff);
        return;
    }

    const unsigned char *eph_c   = req + 4;
    const unsigned char *nonce_c = eph_c + 32;
    const unsigned char *iid_c   = nonce_c + CDSM_NONCE_WIRE_SIZE;
    const unsigned char *tag_c   = iid_c + CDSM_IID_SIZE;

    unsigned char tag_calc[32];
    if (cdsm_hs_client_tag(eph_c, nonce_c, iid_c, tag_calc) != 0 ||
        CRYPTO_memcmp(tag_c, tag_calc, sizeof(tag_calc)) != 0) {
        /* Client sans PSK : aucune réponse. Compté, non journalisé par
           tentative (le quota de débit borne déjà la cadence). */
        __sync_fetch_and_add(&shm_info->stat_handshake_tag_rejects, 1);
        return;
    }

    unsigned char eph_s_priv[32], eph_s_pub[32];
    unsigned char ss[32], session[32], tag_s[32];
    if (cdsm_x25519_keypair(eph_s_priv, eph_s_pub) == 0 &&
        cdsm_x25519_shared(eph_s_priv, eph_c, ss) == 0 &&
        cdsm_derive_session(ss, sizeof(ss), nonce_c, CDSM_NONCE_WIRE_SIZE,
                            iid_c, cdsm_local_iid, session) == 0 &&
        cdsm_hs_server_tag(eph_c, nonce_c, iid_c, tag_c,
                           eph_s_pub, cdsm_local_iid, tag_s) == 0) {
        char peer_ip[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &caddr->sin_addr, peer_ip, sizeof(peer_ip)) &&
            memcmp(iid_c, cdsm_local_iid, CDSM_IID_SIZE) != 0) {
            /* Stocker AVANT de répondre : le client peut émettre dès
               réception, le serveur doit déjà connaître la clé. Un
               self-handshake (même iid) n'a pas de session : en loopback il
               aurait la même IP source que les pairs. */
            cdsm_sessions_store(peer_ip, iid_c, session);
        }
        unsigned char rsp[CDSM_HS_SERVER_SEND_SIZE];
        memcpy(rsp, eph_s_pub, 32);
        memcpy(rsp + 32, cdsm_local_iid, CDSM_IID_SIZE);
        memcpy(rsp + 32 + CDSM_IID_SIZE, tag_s, sizeof(tag_s));
        if (write_exact(cfd, rsp, sizeof(rsp)) != 0) {
            snprintf(buff, sizeof(buff),
                     "[handshaker.c] Erreur écriture réponse handshake [%s]",
                     strerror(errno));
            Log(LOG_ERR, buff);
        }
    }
    OPENSSL_cleanse(eph_s_priv, sizeof(eph_s_priv));
    OPENSSL_cleanse(ss, sizeof(ss));
    OPENSSL_cleanse(session, sizeof(session));
}

/* Prépare le socket d'écoute du handshake. Retourne le fd, ou -1.
   `verbose` : journaliser la cause de l'échec (1re tentative seulement,
   pour ne pas noyer le log toutes les secondes). */
static int open_handshake_listener(int verbose) {
    int sockfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sockfd == -1) {
       if (verbose) {
          snprintf(buff,sizeof(buff),"[handshaker.c] Erreur socket [%s]", strerror(errno));
          Log(LOG_ERR,buff);
       }
       return -1;
    }
    int opt=1; setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr; memset(&addr,0,sizeof(addr));
    addr.sin_family = AF_INET; addr.sin_port = htons(port+1);
    char *local_ip = find_local_ip_in_network_cidr(cidr);
    if (!local_ip) {
       if (verbose) {
          snprintf(buff,sizeof(buff),"[handshaker.c] Aucune IP locale dans le CIDR %s — listener handshake non demarre",
                   cidr ? cidr : "(null)");
          Log(LOG_ERR,buff);
       }
       close(sockfd);
       return -1;
    }
    int conv = inet_pton(AF_INET, local_ip, &addr.sin_addr);
    if (conv != 1) {
       if (verbose) {
          snprintf(buff,sizeof(buff),"[handshaker.c] IP locale illisible (%s) [%s]", local_ip, strerror(errno));
          Log(LOG_ERR,buff);
       }
       free(local_ip);
       close(sockfd);
       return -1;
    }
    /* Adresse d'écoute mémorisée pour le message de démarrage. */
    char bind_ip[INET_ADDRSTRLEN];
    snprintf(bind_ip,sizeof(bind_ip),"%s",local_ip);
    free(local_ip);

    if (bind(sockfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
       if (verbose) {
          snprintf(buff,sizeof(buff),"[handshaker.c] Erreur bind sur %s:%d [%s]",
                   bind_ip, port+1, strerror(errno));
          Log(LOG_ERR,buff);
       }
       close(sockfd);
       return -1;
    }
    if (listen(sockfd, 16) < 0) {
       if (verbose) {
          snprintf(buff,sizeof(buff),"[handshaker.c] Erreur listen [%s]", strerror(errno));
          Log(LOG_ERR,buff);
       }
       close(sockfd);
       return -1;
    }
    snprintf(buff,sizeof(buff),"[handshaker.c] Handshake v%d pret sur %s:%d (IP locale, pas INADDR_ANY)",
             CDSM_PROTO_VERSION, bind_ip, port+1);
    Log(LOG_INFO,buff);
    return sockfd;
}

void* cdsm_handshake_listener_thread(void *arg) {
    cdsm_shm_info_t *shm_info = (cdsm_shm_info_t*)arg;
    /* Le bind étant désormais lié à une IP locale précise, il peut échouer
       là où INADDR_ANY réussissait (interface pas encore levée, IP retirée).
       On réessaie comme le fait ensure_listener() pour refresh_shm.c : un
       listener de découverte mort en silence condamne le nœud à l'isolement. */
    int sockfd = -1, tentative = 0;
    while (sockfd < 0) {
        if (cdsm_global_stop || shm_info->stop_thread) return NULL;
        sockfd = open_handshake_listener(tentative == 0);
        tentative++;
        if (sockfd < 0) {
            if (tentative % 60 == 0) {
                /* Rythme : 1 ligne/minute, pas 1 ligne/seconde. */
                char *ip = find_local_ip_in_network_cidr(cidr);
                snprintf(buff,sizeof(buff),"[handshaker.c] Ecoute handshake toujours impossible apres %d tentatives (IP locale dans %s : %s, port %d)",
                         tentative, cidr ? cidr : "(null)", ip ? ip : "AUCUNE", port+1);
                Log(LOG_ERR,buff);
                free(ip);
            }
            /* cdsm_cleanup() fait pthread_join sur ce thread : on dort par
               petites tranches pour que l'arret reste reactionnel meme quand
               le bind echoue en boucle. */
            for (int k = 0; k < 10 && !cdsm_global_stop && !shm_info->stop_thread; k++)
                usleep(100000); /* 100 ms x 10 = 1 s */
        }
    }
    shm_info->handshake_listener_fd = sockfd;

    hs_rl_t rl;
    memset(&rl, 0, sizeof(rl));
    rl.max      = hs_env_uint("CDSM_HS_RATE_MAX", CDSM_HS_RL_MAX_DEFAULT, 1000000u);
    rl.window_s = hs_env_uint("CDSM_HS_RATE_WINDOW", CDSM_HS_RL_WINDOW_DEFAULT, 86400u);
    if (rl.window_s == 0) rl.window_s = CDSM_HS_RL_WINDOW_DEFAULT;
    unsigned read_timeout_ms = hs_env_uint("CDSM_HS_READ_TIMEOUT_MS",
                                           CDSM_HS_READ_TIMEOUT_MS_DEFAULT, 60000u);
    if (read_timeout_ms == 0) read_timeout_ms = CDSM_HS_READ_TIMEOUT_MS_DEFAULT;

    hs_conn_t conns[CDSM_HS_MAX_CONN];
    for (int i = 0; i < CDSM_HS_MAX_CONN; i++) conns[i].fd = -1;

    while (!cdsm_global_stop && !shm_info->stop_thread) {
        uint64_t now = hs_monotonic_ms();
        int wait_ms = 100;   /* réveil périodique pour vérifier l'arrêt */

        struct pollfd pfds[CDSM_HS_MAX_CONN + 1];
        int pconn[CDSM_HS_MAX_CONN + 1];
        pfds[0].fd = sockfd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pconn[0] = -1;
        int nfds = 1;

        for (int i = 0; i < CDSM_HS_MAX_CONN; i++) {
            if (conns[i].fd < 0) continue;
            if (now >= conns[i].deadline_ms) {
                /* Deadline absolue dépassée : le client n'a pas envoyé sa
                   requête complète à temps, on libère l'emplacement. */
                close(conns[i].fd);
                conns[i].fd = -1;
                continue;
            }
            uint64_t rem = conns[i].deadline_ms - now;
            if (rem < (uint64_t)wait_ms) wait_ms = (int)rem;
            pfds[nfds].fd = conns[i].fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            pconn[nfds] = i;
            nfds++;
        }
        if (wait_ms < 1) wait_ms = 1;

        int pr = poll(pfds, (nfds_t)nfds, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            snprintf(buff, sizeof(buff), "[handshaker.c] Erreur poll [%s]", strerror(errno));
            Log(LOG_ERR, buff);
            continue;
        }
        if (pr == 0) continue;

        now = hs_monotonic_ms();

        if (pfds[0].revents & (POLLERR | POLLNVAL)) {
            snprintf(buff, sizeof(buff), "[handshaker.c] Socket d'ecoute en erreur — arret du listener");
            Log(LOG_ERR, buff);
            break;
        }

        /* Acceptation d'une nouvelle connexion. Le quota D-13 s'applique
           avant toute lecture ; au-delà, fermeture immédiate sans réponse. */
        if (pfds[0].revents & POLLIN) {
            struct sockaddr_in caddr;
            socklen_t clen = sizeof(caddr);
            int cfd = accept(sockfd, (struct sockaddr *)&caddr, &clen);
            if (cfd < 0) {
                if (errno != EINTR) {
                    snprintf(buff, sizeof(buff), "[handshaker.c] Erreur accept [%s]", strerror(errno));
                    Log(LOG_ERR, buff);
                }
            } else {
                /* R-21 : pas de fuite du fd accepté dans un exec. */
                int cfd_flags = fcntl(cfd, F_GETFD);
                if (cfd_flags >= 0) (void)fcntl(cfd, F_SETFD, cfd_flags | FD_CLOEXEC);

                int first_reject = 0;
                if (!hs_rl_allow(&rl, (uint32_t)caddr.sin_addr.s_addr,
                                 hs_monotonic_s(), &first_reject)) {
                    if (first_reject) {
                        char ipstr[INET_ADDRSTRLEN];
                        if (!inet_ntop(AF_INET, &caddr.sin_addr, ipstr, sizeof(ipstr)))
                            snprintf(ipstr, sizeof(ipstr), "(illisible)");
                        snprintf(buff, sizeof(buff),
                                 "[handshaker.c] Limite de debit handshake atteinte pour %s (%u requetes / %u s) — connexions refusees jusqu'a la fin de la fenetre",
                                 ipstr, rl.max, rl.window_s);
                        Log(LOG_WARN, buff);
                    }
                    __sync_fetch_and_add(&shm_info->stat_handshake_throttled, 1);
                    close(cfd);
                } else {
                    int slot = -1;
                    for (int i = 0; i < CDSM_HS_MAX_CONN; i++) {
                        if (conns[i].fd < 0) { slot = i; break; }
                    }
                    if (slot < 0) {
                        /* Table d'emplacements saturée par des clients lents
                           (flood distribué) : on ferme sans lire ni répondre. */
                        close(cfd);
                    } else {
                        conns[slot].fd = cfd;
                        conns[slot].addr = caddr;
                        conns[slot].got = 0;
                        conns[slot].deadline_ms = now + (uint64_t)read_timeout_ms;
                        struct timeval stv;
                        stv.tv_sec = read_timeout_ms / 1000;
                        stv.tv_usec = (read_timeout_ms % 1000) * 1000;
                        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
                    }
                }
            }
        }

        /* Lecture des connexions en cours, sans jamais bloquer : chaque
           emplacement avance au rythme de ses octets, sous sa deadline. */
        for (int i = 1; i < nfds; i++) {
            int idx = pconn[i];
            if (idx < 0 || conns[idx].fd < 0) continue;
            short re = pfds[i].revents;
            if (!(re & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) continue;
            if (now >= conns[idx].deadline_ms) {
                close(conns[idx].fd);
                conns[idx].fd = -1;
                continue;
            }
            int complete = 0, drop = 0;
            for (;;) {
                size_t room = sizeof(conns[idx].buf) - conns[idx].got;
                ssize_t r = recv(conns[idx].fd, conns[idx].buf + conns[idx].got,
                                 room, MSG_DONTWAIT);
                if (r > 0) {
                    conns[idx].got += (size_t)r;
                    if (conns[idx].got == sizeof(conns[idx].buf)) {
                        complete = 1;
                        break;
                    }
                    continue;
                }
                if (r == 0) { drop = 1; break; }
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                drop = 1;
                break;
            }
            if (complete) {
                hs_handle_complete(shm_info, conns[idx].fd, &conns[idx].addr,
                                   conns[idx].buf);
                close(conns[idx].fd);
                conns[idx].fd = -1;
            } else if (drop) {
                close(conns[idx].fd);
                conns[idx].fd = -1;
            }
        }
    }

    for (int i = 0; i < CDSM_HS_MAX_CONN; i++) {
        if (conns[i].fd >= 0) close(conns[i].fd);
    }
    close(sockfd);
    shm_info->handshake_listener_fd = -1;
    return NULL;
}