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
#include <openssl/sha.h>
#include <openssl/opensslv.h>
#include <openssl/evp.h>
#include "cdsm_common.h"
#include "cdsm_crypto.h"
#include "cdsm_proto.h"

extern volatile int cdsm_global_stop;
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
 * Protocole v4 :
 *   client -> serveur : [u32 version][16 nonce][16 iid_client]
 *   serveur -> client : [32 SHA256(nonce‖secret_étiré)][16 iid_serveur]
 *
 * Le token ne transite jamais en clair — et depuis D-13, sa dérivation brute
 * non plus : la preuve porte sur le secret étiré PBKDF2 (32 o). Répondre à
 * n'importe quel nonce avec un hash rapide du token brut faisait du handshake
 * une oracle de brute-force hors-ligne ; avec le secret, l'oracle en ligne ne
 * vérifie plus qu'un matériau de 256 bits et l'attaque dictionnaire doit
 * refaire le PBKDF2 par candidat.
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

        /* Timeout de lecture borne : un client qui se connecte puis se tait ne
           doit pas immobiliser ce thread (il borne la cadence de decouverte). */
        struct timeval rtv; rtv.tv_sec = 2; rtv.tv_usec = 0;
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &rtv, sizeof(rtv));

        uint32_t net_ver = 0;
        unsigned char nonce[16], peer_iid[CDSM_IID_SIZE];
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
        } else if (read_exact(cfd, nonce, sizeof(nonce)) != 0) {
            valid = 0;
        } else if (read_exact(cfd, peer_iid, sizeof(peer_iid)) != 0) {
            valid = 0;
        }

        if (valid) {
            unsigned char hash[32];
            /* D-13 : la preuve d'appartenance porte sur le secret etire, plus
               sur le token brut. L'oracle hors-ligne (repondre a n'importe quel
               nonce) ne verifie plus un secret humain mais 32 octets etires :
               le brute-force dictionnaire doit refaire le PBKDF2 par candidat. */
            if (cdsm_hash_nonce_secret(nonce, sizeof(nonce), cdsm_secret, CDSM_SECRET_SIZE, hash) == 0) {
                unsigned char rsp[CDSM_HS_SERVER_SEND_SIZE];
                memcpy(rsp, hash, sizeof(hash));
                memcpy(rsp + sizeof(hash), cdsm_local_iid, CDSM_IID_SIZE);
                if (write_exact(cfd, rsp, sizeof(rsp)) != 0) {
                    snprintf(buff,sizeof(buff),"[handshaker.c] Erreur écriture réponse handshake [%s]", strerror(errno));
                    Log(LOG_ERR,buff);
                }
            }
        }
        close(cfd);
    }
    close(sockfd);
    shm_info->handshake_listener_fd = -1;
    return NULL;
}