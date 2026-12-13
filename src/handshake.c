#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/select.h>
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

/* Lecture bloquante jusqu'à `len` octets. Retourne 0 si tout est lu. */
static int read_exact(int fd, void *buf, size_t len) {
    unsigned char *p = (unsigned char *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t r = read(fd, p + got, len - got);
        if (r == 0) return -1;          /* EOF premature */
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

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
 * non plus : la preuve porte sur une sous-clé du secret étiré PBKDF2 (32 o).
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
 * du PBKDF2 par candidat domine de toute façon. Surchargeable par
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

    while (!cdsm_global_stop && !shm_info->stop_thread) {
        fd_set rfds; FD_ZERO(&rfds); FD_SET(sockfd, &rfds);
        struct timeval tv; tv.tv_sec = 1; tv.tv_usec = 0;
        int sel = select(sockfd+1, &rfds, NULL, NULL, &tv);
        if (sel <= 0) continue; // timeout/interrupt
        struct sockaddr_in caddr; socklen_t clen=sizeof(caddr);
        int cfd = accept(sockfd, (struct sockaddr*)&caddr, &clen);
        if (cfd < 0) {
            if (errno==EINTR) continue;
            snprintf(buff,sizeof(buff),"[handshaker.c] Erreur accept [%s]", strerror(errno));
            Log(LOG_ERR,buff);
            continue;
        }
        /* R-21 : pas de fuite du fd accepté dans un exec. */
        int cfd_flags = fcntl(cfd, F_GETFD);
        if (cfd_flags >= 0) (void)fcntl(cfd, F_SETFD, cfd_flags | FD_CLOEXEC);

        /* D-13 : quota par IP source. Au-delà, fermeture immédiate — ni
           lecture (un client muet ne coûte pas 2 s au thread unique), ni
           réponse (aucun oracle). Le refus est compté pour le bilan de
           cleanup et journalisé une fois par IP et par fenêtre. */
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
            continue;
        }

        /* Timeout de lecture borne : un client qui se connecte puis se tait ne
           doit pas immobiliser ce thread (il borne la cadence de decouverte). */
        struct timeval rtv; rtv.tv_sec = 2; rtv.tv_usec = 0;
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &rtv, sizeof(rtv));

        uint32_t net_ver = 0;
        unsigned char hsbuf[CDSM_HS_CLIENT_SEND_SIZE];
        int valid = 1;

        if (read_exact(cfd, &net_ver, sizeof(net_ver)) != 0) {
            valid = 0;
        } else if (ntohl(net_ver) != (uint32_t)CDSM_PROTO_VERSION) {
            /* Protocole incompatible : on ferme sans repondre, le client
               abandonnera. Evolution incompatible assumee (cf. README). */
            snprintf(buff,sizeof(buff),
                     "[handshaker.c] Protocole incompatible (recu v%u, attendu v%d) — rejet\n",
                     ntohl(net_ver), CDSM_PROTO_VERSION);
            Log(LOG_WARN,buff);
            valid = 0;
        } else if (read_exact(cfd, hsbuf, sizeof(hsbuf) - 4) != 0) {
            valid = 0;
        }

        if (valid) {
            /* La version a été lue à part : hsbuf commence à eph_c. */
            const unsigned char *eph_c  = hsbuf;
            const unsigned char *nonce_c = eph_c + 32;
            const unsigned char *iid_c  = nonce_c + CDSM_NONCE_WIRE_SIZE;
            const unsigned char *tag_c  = iid_c + CDSM_IID_SIZE;

            unsigned char tag_calc[32];
            if (cdsm_hs_client_tag(eph_c, nonce_c, iid_c, tag_calc) != 0 ||
                CRYPTO_memcmp(tag_c, tag_calc, sizeof(tag_calc)) != 0) {
                /* Client sans PSK : aucune réponse. Compté, non journalisé
                   par tentative (le quota de débit borne déjà la cadence). */
                __sync_fetch_and_add(&shm_info->stat_handshake_tag_rejects, 1);
            } else {
                unsigned char eph_s_priv[32], eph_s_pub[32];
                unsigned char ss[32], session[32], tag_s[32];
                if (cdsm_x25519_keypair(eph_s_priv, eph_s_pub) == 0 &&
                    cdsm_x25519_shared(eph_s_priv, eph_c, ss) == 0 &&
                    cdsm_derive_session(ss, sizeof(ss), nonce_c, CDSM_NONCE_WIRE_SIZE,
                                        iid_c, cdsm_local_iid, session) == 0 &&
                    cdsm_hs_server_tag(eph_c, nonce_c, iid_c, tag_c,
                                       eph_s_pub, cdsm_local_iid, tag_s) == 0) {
                    char peer_ip[INET_ADDRSTRLEN];
                    if (inet_ntop(AF_INET, &caddr.sin_addr, peer_ip, sizeof(peer_ip)) &&
                        memcmp(iid_c, cdsm_local_iid, CDSM_IID_SIZE) != 0) {
                        /* Stocker AVANT de répondre : le client peut émettre
                           dès réception, le serveur doit déjà connaître la clé.
                           Un self-handshake (même iid) n'a pas de session : en
                           loopback il aurait la même IP source que les pairs. */
                        cdsm_sessions_store(peer_ip, iid_c, session);
                    }
                    unsigned char rsp[CDSM_HS_SERVER_SEND_SIZE];
                    memcpy(rsp, eph_s_pub, 32);
                    memcpy(rsp + 32, cdsm_local_iid, CDSM_IID_SIZE);
                    memcpy(rsp + 32 + CDSM_IID_SIZE, tag_s, sizeof(tag_s));
                    if (write_exact(cfd, rsp, sizeof(rsp)) != 0) {
                        snprintf(buff,sizeof(buff),"[handshaker.c] Erreur écriture réponse handshake [%s]", strerror(errno));
                        Log(LOG_ERR,buff);
                    }
                }
                OPENSSL_cleanse(eph_s_priv, sizeof(eph_s_priv));
                OPENSSL_cleanse(ss, sizeof(ss));
                OPENSSL_cleanse(session, sizeof(session));
            }
        }
        close(cfd);
    }
    close(sockfd);
    shm_info->handshake_listener_fd = -1;
    return NULL;
}