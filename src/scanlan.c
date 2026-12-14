#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/time.h>
#include <sys/select.h>
#include <ifaddrs.h>
#include <errno.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/sha.h>
#include <openssl/crypto.h>
#include <time.h>
#include "cdsm_common.h"
#include "cdsm_proto.h"
#include "cdsm_crypto.h"
#include "cdsm_sessions.h"

/* ================================================================
 * Paramètres de scan réseau — valeurs par défaut surchargeables
 * par variables d'environnement :
 *   CDSM_SCAN_WORKERS       : taille du pool de threads de scan
 *   CDSM_SCAN_MAX_HOSTS     : nombre max d'adresses scannées (garde-fou)
 *   CDSM_CONNECT_TIMEOUT_MS : timeout du connect non bloquant (handshake)
 * ================================================================ */
#define CDSM_SCAN_WORKERS_DEFAULT       64
#define CDSM_SCAN_MAX_HOSTS_DEFAULT     1024  /* ~ /22 */
#define CDSM_CONNECT_TIMEOUT_MS_DEFAULT 800

extern void Log(unsigned short int mode,char *message);
extern int has_jeton;
extern void release_jeton();
extern int establish_connection(connection_info_t* , const char* , int );
extern void cdsm_flush_pending_init();
extern const char *token;
static __thread char aux[4096]; /* buffer de log thread-local */
void* update_ips(void*);
cdsm_peer_t *generate_peers(const char *, int , int* );
char *find_local_ip_in_network_cidr(const char *);

/* ================================================================
 * D-1 : adresses IP de cette machine, exclues du scan
 * ================================================================
 * Le scan parcourt tout le CIDR, y compris les adresses qui sont les
 * nôtres. Sans filtre, une machine dont le listener de découverte
 * répondait sur une adresse qu'elle ne possède pas — c'est exactement ce
 * que produit un bind INADDR_ANY : le listener répond sur TOUTES les
 * adresses du CIDR qui sont routables localement, dont 127.0.0.0/8 si le
 * CIDR est un préfixe loopback. Le nœud s'enregistrait alors comme son
 * propre pair sur chacune d'elles : mesuré à 244 enregistrements pour un
 * nœud seul sur un /24 loopback, avec diffusion de la SHM vers soi-même.
 *
 * Le listener de handshake n'écoutant plus que sur l'IP locale
 * (handshake.c), cette barrière est une défense en profondeur : elle
 * garantit l'invariant « je n'apparais dans ma propre table que sous mon
 * IP canonique » même si un bind trop large réapparaît.
 *
 * L'IP locale canonique est VOLONTAIREMENT conservée : le design la
 * compte dans la table (cdsm_peer_count >= 1 signifie « moi, et peut-être
 * d'autres »), et cdsm_peer_min_ip()/find_local_index() en dépendent. Ce
 * sont les ALIAS qui sont écartés. */
#define CDSM_LOCAL_ADDR_MAX 16

typedef struct {
    struct in_addr v[CDSM_LOCAL_ADDR_MAX]; /* network byte order */
    int n;
    int saturated;                        /* plus de CDSM_LOCAL_ADDR_MAX alias */
} local_addrs_t;

/* Remplit `out` avec les adresses IPv4 locales SAUF l'IP canonique du CIDR.
   Retourne le nombre d'adresses retenues (0 = rien à exclure). */
static int collect_alias_addrs(const char *cidr_str, local_addrs_t *out) {
    memset(out, 0, sizeof(*out));
    char *canon = find_local_ip_in_network_cidr(cidr_str);
    struct in_addr canon_addr;
    int have_canon = 0;
    if (canon && inet_pton(AF_INET, canon, &canon_addr) == 1) have_canon = 1;

    struct ifaddrs *ifa = NULL, *it;
    if (getifaddrs(&ifa) != 0) { free(canon); return 0; }
    for (it = ifa; it; it = it->ifa_next) {
        if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET) continue;
        struct in_addr a = ((struct sockaddr_in *)it->ifa_addr)->sin_addr;
        if (have_canon && a.s_addr == canon_addr.s_addr) continue;
        if (out->n < CDSM_LOCAL_ADDR_MAX) out->v[out->n++] = a;
        else out->saturated = 1;
    }
    freeifaddrs(ifa);
    free(canon);
    return out->n;
}

static int is_local_alias(const local_addrs_t *L, const struct in_addr *a) {
    for (int i = 0; i < L->n; i++)
        if (L->v[i].s_addr == a->s_addr) return 1;
    return 0;
}

/* Contexte partagé par les workers du pool de scan */
typedef struct {
    uint32_t base;            /* adresse réseau (host order) */
    uint32_t total;           /* nombre d'adresses à scanner */
    int      port;            /* port cluster (handshake = port+1) */
    int      timeout_ms;      /* timeout connect non bloquant */
    uint32_t next;            /* prochain index à traiter (protégé par mtx) */
    pthread_mutex_t mtx;
    cdsm_peer_t *found;       /* pairs validés (ip + iid), dimensionné à total */
    int      found_count;     /* protégé par mtx */
    local_addrs_t aliases;    /* adresses locales à ne pas sonder (D-1) */
    int      skipped;         /* probes écartés car alias locaux (protégé par mtx) */
} scan_ctx_t;

/* Lecture d'un entier depuis l'environnement avec valeur par défaut et borne min */
static int env_int(const char *name, int defval, int minval) {
    const char *v = getenv(name);
    if (!v || !*v) return defval;
    char *end = NULL;
    long n = strtol(v, &end, 10);
    if (end == v || n < (long)minval || n > (long)INT_MAX) return defval;
    return (int)n;
}

char *find_local_ip_in_network_cidr(const char *lan_cidr)
{
    struct ifaddrs *interfaces, *iface;
    char *ip_trouvee = NULL;
    char copie_cidr[64];
    struct in_addr reseau_cidr;
    uint32_t masque_reseau;

    // Copie et découpage du CIDR
    strncpy(copie_cidr, lan_cidr, sizeof(copie_cidr)-1);
    copie_cidr[sizeof(copie_cidr)-1] = '\0';
    char *barre = strchr(copie_cidr, '/');
    if (!barre) {
	Log(LOG_ERR,"Format CIDR invalide");
        return NULL;
    }
    *barre = '\0';
    int prefixe = 0;
    if (cdsm_parse_prefix(barre + 1, &prefixe) != 0) {
        Log(LOG_ERR,"Préfixe CIDR invalide");
        return NULL;
    }

    // Conversion adresse réseau
    if (inet_pton(AF_INET, copie_cidr, &reseau_cidr) != 1) {
	Log(LOG_ERR,"Format NETWORK invalide");
        return NULL;
    }

    // Calcul du masque réseau
    if (prefixe < 0 || prefixe > 32) {
	Log(LOG_ERR,"Préfixe CIDR invalide");
        return NULL;
    }
    uint32_t masque_host = prefixe ? (0xFFFFFFFF << (32 - prefixe)) : 0;
    masque_reseau = htonl(masque_host);

    // Calcul partie réseau CIDR
    uint32_t partie_reseau = reseau_cidr.s_addr & masque_reseau;

    /* Harnais loopback (tests/netns sans user namespace) : autorise
       l'epinglage de l'IP locale sur une adresse du CIDR qui n'est pas
       configuree sur une interface (ex. 127.99.0.1, couverte par la route
       loopback). Validee contre le CIDR ; valeur hors reseau = ignoree.
       Jamais posee en production. */
    const char *forced = getenv("CDSM_LAB_LOCAL_IP");
    if (forced && *forced) {
        struct in_addr fa;
        if (inet_pton(AF_INET, forced, &fa) == 1) {
            uint32_t fh = ntohl(fa.s_addr);
            uint32_t base = ntohl(reseau_cidr.s_addr) & masque_host;
            uint64_t span = (prefixe == 0) ? (1ULL << 32)
                          : (prefixe == 32 ? 1ULL : (1ULL << (32 - prefixe)));
            if ((uint64_t)fh >= (uint64_t)base && (uint64_t)fh < (uint64_t)base + span) {
                char *dup = strdup(forced);
                if (dup) return dup;
            }
        }
    }

    // Parcours des interfaces
    if (getifaddrs(&interfaces) == -1) {
        Log(LOG_ERR,"Erreur recuperation des interfaces réseau");
        return NULL;
    }

    for (iface = interfaces; iface; iface = iface->ifa_next) {
        if (!iface->ifa_addr || iface->ifa_addr->sa_family != AF_INET)
            continue;

        struct sockaddr_in *adresse = (struct sockaddr_in*)iface->ifa_addr;
        uint32_t partie_interface = adresse->sin_addr.s_addr & masque_reseau;

        if (partie_interface == partie_reseau) {
            /* inet_ntop et non inet_ntoa : cette fonction est appelee par
               plusieurs threads (scan, diffusion, init) et inet_ntoa rend un
               buffer statique partage — POSIX ne la garantit pas reentrante.
               On formate dans un buffer local, puis on en possede une copie. */
            char ipbuf[INET_ADDRSTRLEN];
            if (!inet_ntop(AF_INET, &adresse->sin_addr, ipbuf, sizeof(ipbuf))) {
                Log(LOG_ERR, "[scanlan.c] inet_ntop a echoue pour l'IP locale");
                break;
            }
            ip_trouvee = strdup(ipbuf);
            if (!ip_trouvee) {
                Log(LOG_ERR, "[scanlan.c] strdup echoue pour IP locale");
            }
            break;
        }
    }

    freeifaddrs(interfaces);
    return ip_trouvee;
}

/* Parse un CIDR -> adresse réseau (host order) + nombre d'adresses.
   Retourne 0 si OK, -1 si CIDR invalide, -2 si plage trop large. */
static int parse_cidr(const char *net_cidr, uint32_t *net_out, uint32_t *count_out, uint32_t max_hosts) {
    char ipbuf[64];
    strncpy(ipbuf, net_cidr, sizeof(ipbuf)-1);
    ipbuf[sizeof(ipbuf)-1] = '\0';
    char *slash = strchr(ipbuf, '/');
    if (!slash) return -1;
    *slash = '\0';
    int prefix = 0;
    if (cdsm_parse_prefix(slash + 1, &prefix) != 0) return -1;

    struct in_addr a;
    if (inet_pton(AF_INET, ipbuf, &a) != 1) return -1;

    uint32_t ip   = ntohl(a.s_addr);
    uint32_t mask = prefix ? (0xFFFFFFFFu << (32 - prefix)) : 0;
    uint32_t base = ip & mask;
    uint64_t hosts = (prefix == 32) ? 1ULL : (1ULL << (32 - prefix));

    if (hosts > (uint64_t)max_hosts) return -2;

    *net_out   = base;
    *count_out = (uint32_t)hosts;
    return 0;
}

/* connect() non bloquant avec timeout. Retourne 0 si connecté, -1 sinon.
   Restaure le mode bloquant d'origine en cas de succès. */
static int connect_timeout(int sock, struct sockaddr_in *addr, int timeout_ms) {
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags == -1) return -1;
    if (fcntl(sock, F_SETFL, flags | O_NONBLOCK) == -1) return -1;

    int r = connect(sock, (struct sockaddr*)addr, sizeof(*addr));
    if (r == 0) { fcntl(sock, F_SETFL, flags); return 0; }
    if (errno != EINPROGRESS) return -1;

    fd_set wf; FD_ZERO(&wf); FD_SET(sock, &wf);
    struct timeval tv;
    tv.tv_sec  = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    if (select(sock + 1, NULL, &wf, NULL, &tv) <= 0) return -1; /* timeout/erreur */

    int err = 0; socklen_t len = sizeof(err);
    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &err, &len) != 0) return -1;
    if (err != 0) return -1;
    fcntl(sock, F_SETFL, flags); /* retour en mode bloquant */
    return 0;
}

/* Sonde une IP : connexion handshake (port+1) + validation token.
   Si le pair est valide, son identité d'instance est copiée dans out_iid.
   Retourne 1 si l'IP est un pair valide, 0 sinon. */
static int probe_ip(const char *ip, int port, int timeout_ms,
                    unsigned char out_iid[CDSM_IID_SIZE]) {
    if (!token) return 0;
    int sock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sock == -1) {
        snprintf(aux,sizeof(aux),"[scanlan.c] Erreur socket pour %s\n", ip);
        Log(LOG_ERR,aux);
        return 0;
    }

    struct sockaddr_in serv_addr;
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port   = htons(port + 1); /* handshake sur port+1 */
    if (inet_pton(AF_INET, ip, &serv_addr.sin_addr) <= 0) { close(sock); return 0; }

    /* Harnais loopback : IP source distincte par noeud (no-op ailleurs). */
    cdsm_lab_bind_source(sock);

    if (connect_timeout(sock, &serv_addr, timeout_ms) != 0) { close(sock); return 0; }

    /* Timeouts read/write pour ne pas bloquer après connexion */
    struct timeval tv;
    tv.tv_sec  = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    if (tv.tv_sec == 0 && tv.tv_usec == 0) tv.tv_sec = 2; /* plancher de sécurité */
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof tv);

    /* Envoi : handshake v6 ECDHE-PSK (format dans cdsm_proto.h). */
    unsigned char req[CDSM_HS_CLIENT_SEND_SIZE];
    uint32_t ver  = htonl((uint32_t)CDSM_PROTO_VERSION);
    unsigned char eph_priv[32], eph_pub[32], nonce[16], tag_c[32], tag_calc[32];
    if (cdsm_x25519_keypair(eph_priv, eph_pub) != 0 ||
        cdsm_generate_nonce(nonce) != 0 ||
        cdsm_hs_client_tag(eph_pub, nonce, cdsm_local_iid, tag_c) != 0) {
        OPENSSL_cleanse(eph_priv, sizeof(eph_priv));
        close(sock);
        return 0;
    }
    memcpy(req, &ver, sizeof(ver));
    memcpy(req + 4, eph_pub, sizeof(eph_pub));
    memcpy(req + 4 + sizeof(eph_pub), nonce, sizeof(nonce));
    memcpy(req + 4 + sizeof(eph_pub) + sizeof(nonce), cdsm_local_iid, CDSM_IID_SIZE);
    memcpy(req + 4 + sizeof(eph_pub) + sizeof(nonce) + CDSM_IID_SIZE, tag_c, sizeof(tag_c));

    size_t sent = 0;
    while (sent < sizeof(req)) {
        /* MSG_NOSIGNAL : la cible peut fermer entre notre connect() et cette
           écriture (elle est morte, ou son listener a été arrêté). write() brut
           tuerait le thread de scan — et donc le nœud — par SIGPIPE. */
        ssize_t w = send(sock, req + sent, sizeof(req) - sent, MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR) continue;   /* HS-3 : signal transitoire */
        if (w <= 0) {
            OPENSSL_cleanse(eph_priv, sizeof(eph_priv));
            close(sock);
            return 0;
        }
        sent += (size_t)w;
    }

    /* Réception : [eph_s 32][iid_s 16][tag_s 32] */
    unsigned char rsp[CDSM_HS_SERVER_SEND_SIZE];
    unsigned char *pr = rsp; size_t need = sizeof(rsp);
    while (need > 0) {
        ssize_t rr = read(sock, pr, need);
        if (rr < 0 && errno == EINTR) continue;  /* HS-3 : signal transitoire */
        if (rr <= 0) {
            OPENSSL_cleanse(eph_priv, sizeof(eph_priv));
            close(sock);
            return 0;
        }
        pr += rr; need -= (size_t)rr;
    }
    close(sock);

    const unsigned char *eph_s = rsp;
    const unsigned char *iid_s = rsp + 32;
    const unsigned char *tag_s = rsp + 32 + CDSM_IID_SIZE;

    /* Authentification du serveur : tag sur tout le transcript. */
    if (cdsm_hs_server_tag(eph_pub, nonce, cdsm_local_iid, tag_c,
                           eph_s, iid_s, tag_calc) != 0 ||
        CRYPTO_memcmp(tag_s, tag_calc, sizeof(tag_calc)) != 0) {
        OPENSSL_cleanse(eph_priv, sizeof(eph_priv));
        return 0;
    }

    /* Clé de session éphémère (forward secrecy). */
    unsigned char ss[32], session[32];
    if (cdsm_x25519_shared(eph_priv, eph_s, ss) != 0 ||
        cdsm_derive_session(ss, sizeof(ss), nonce, CDSM_NONCE_WIRE_SIZE,
                            cdsm_local_iid, iid_s, session) != 0) {
        OPENSSL_cleanse(eph_priv, sizeof(eph_priv));
        OPENSSL_cleanse(ss, sizeof(ss));
        return 0;
    }
    /* Un noeud n'a jamais besoin d'une session avec lui-meme : en loopback,
       le self-scan aurait la meme IP source que les pairs et ecraserait leur
       cle. L'iid du serveur identifie l'identite de l'instance. */
    if (memcmp(iid_s, cdsm_local_iid, CDSM_IID_SIZE) != 0)
        cdsm_sessions_store(ip, iid_s, session);

    OPENSSL_cleanse(eph_priv, sizeof(eph_priv));
    OPENSSL_cleanse(ss, sizeof(ss));
    OPENSSL_cleanse(session, sizeof(session));

    if (out_iid) memcpy(out_iid, iid_s, CDSM_IID_SIZE);
    return 1;
}

/* Worker du pool : consomme les indices d'adresses et sonde chaque IP */
static void* scan_worker(void *arg) {
    scan_ctx_t *c = (scan_ctx_t*)arg;
    for (;;) {
        pthread_mutex_lock(&c->mtx);
        uint32_t i = c->next++;
        pthread_mutex_unlock(&c->mtx);
        if (i >= c->total) break;

        uint32_t v = c->base + i;
        char ip[16];
        snprintf(ip, sizeof ip, "%u.%u.%u.%u",
                 (v>>24)&0xFF, (v>>16)&0xFF, (v>>8)&0xFF, v&0xFF);

        /* D-1 : ne jamais sonder une adresse qui est la nôtre, sauf l'IP
           canonique (cf. commentaire de local_addrs_t). Sans cela un nœud
           s'enregistre comme pair sur ses propres alias. */
        struct in_addr cand;
        cand.s_addr = htonl(v);
        if (is_local_alias(&c->aliases, &cand)) {
            pthread_mutex_lock(&c->mtx);
            c->skipped++;
            pthread_mutex_unlock(&c->mtx);
            continue;
        }

        cdsm_peer_t peer;
        memset(&peer, 0, sizeof(peer));
        snprintf(peer.ip, sizeof(peer.ip), "%s", ip);
        if (probe_ip(ip, c->port, c->timeout_ms, peer.iid)) {
            pthread_mutex_lock(&c->mtx);
            c->found[c->found_count++] = peer;
            pthread_mutex_unlock(&c->mtx);
        }
    }
    return NULL;
}

cdsm_peer_t *generate_peers(const char *net_cidr, int port, int* count) {
    int max_hosts  = env_int("CDSM_SCAN_MAX_HOSTS", CDSM_SCAN_MAX_HOSTS_DEFAULT, 1);
    int workers    = env_int("CDSM_SCAN_WORKERS", CDSM_SCAN_WORKERS_DEFAULT, 1);
    int timeout_ms = env_int("CDSM_CONNECT_TIMEOUT_MS", CDSM_CONNECT_TIMEOUT_MS_DEFAULT, 1);

    uint32_t base = 0, total = 0;
    int rc = parse_cidr(net_cidr, &base, &total, (uint32_t)max_hosts);
    if (rc != 0) {
        if (rc == -2) {
            snprintf(aux,sizeof(aux),"[scanlan.c] Plage CIDR trop large (> %d adresses, CDSM_SCAN_MAX_HOSTS) -> scan refusé\n", max_hosts);
            Log(LOG_ERR,aux);
        } else {
            Log(LOG_ERR,"[scanlan.c] CIDR invalide -> scan impossible");
        }
        *count = 0;
        return NULL;
    }

    scan_ctx_t c;
    c.base = base; c.total = total; c.port = port;
    c.timeout_ms = timeout_ms; c.next = 0; c.found_count = 0; c.skipped = 0;
    int n_alias = collect_alias_addrs(net_cidr, &c.aliases);
    pthread_mutex_init(&c.mtx, NULL);
    c.found = malloc((size_t)total * sizeof(cdsm_peer_t));
    if (!c.found) {
        Log(LOG_ERR,"[scanlan.c] Allocation résultats scan impossible");
        pthread_mutex_destroy(&c.mtx);
        *count = 0;
        return NULL;
    }

    int nworkers = ((uint32_t)workers < total) ? workers : (int)total;
    if (nworkers < 1) nworkers = 1;
    pthread_t *th = malloc((size_t)nworkers * sizeof(pthread_t));
    if (!th) {
        Log(LOG_ERR,"[scanlan.c] Allocation pool de threads impossible");
        free(c.found);
        pthread_mutex_destroy(&c.mtx);
        *count = 0;
        return NULL;
    }

    Log(LOG_INFO, "Start of lan network scan for cluster members.");
    for (int i = 0; i < nworkers; i++) {
        int rc = pthread_create(&th[i], NULL, scan_worker, &c);
        if (rc != 0) {
            char errbuf[128];
            snprintf(errbuf, sizeof(errbuf), "[scanlan.c] Erreur creation thread scan: %s", strerror(rc));
            Log(LOG_ERR, errbuf);
            th[i] = 0;
            continue;
        }
    }
    for (int i = 0; i < nworkers; i++) {
        if (th[i]) pthread_join(th[i], NULL);
    }

    /* Journaliser l'écart D-1 : le nombre d'adresses locales non sondées
       est la grandeur qui distingue un nœud sain (0..1) d'un nœud qui
       s'auto-enregistre (des dizaines). */
    if (n_alias > 0) {
        snprintf(aux, sizeof aux,
                 "[scanlan.c] %d adresse(s) locale(s) non canonique(s) exclue(s) du scan (D-1)%s\n",
                 c.skipped, c.aliases.saturated ? " [liste tronquee]" : "");
        Log(LOG_INFO, aux);
    }
    Log(LOG_INFO, "End of lan network scan for cluster members.");

    free(th);
    /* Compactage : ne garder que les entrées réellement remplies (un thread de
       scan qui echoue laisse des troues). */
    if (c.found_count < (int)total) {
        cdsm_peer_t *packed = realloc(c.found, (size_t)(c.found_count ? c.found_count : 1) * sizeof(cdsm_peer_t));
        if (packed) c.found = packed;
    }
    *count = c.found_count;
    pthread_mutex_destroy(&c.mtx);
    return c.found;
}

void* update_ips(void* arg) {
    cdsm_shm_info_t* shm_info = (cdsm_shm_info_t*) arg;

    while (! shm_info->stop_thread) {
        int new_count = 0;
        cdsm_peer_t *new_peers = generate_peers(cidr, port, &new_count);
        if (new_peers) {
            char *local_ip_tmp = find_local_ip_in_network_cidr(cidr);

            /* Retire les pairs que le scan ne voit plus (partis). Fait avant le
               remplacement pour que la purge n'efface pas les compteurs
               d'echec enregistres sur les pairs restants.
               R-6 : un scan vide est transitoire (aucune sonde n'a abouti,
               y compris la sonde locale) — ne pas purger toute la table. */
            cdsm_peers_prune_after_scan(new_peers, new_count);
            if (new_count == 0) {
                Log(LOG_WARN, "[scanlan.c] Scan vide — purge des pairs ignoree (transitoire)");
            }

            /* Remplacement atomique + calcul des IP à ré-initialiser.
               cdsm_peers_replace_locked compare les iid : un pair présent avec
               une iid différente a REDÉMARRÉ, il est donc ré-enfilé. */
            int needs_cnt = 0, any_added = 0;
            char **needs = NULL;
            char min_copy[16];
            int have_min = 0;
            CDSM_GLOBALS_WRLOCK();
            int previous_count = cdsm_peer_count;
            needs = cdsm_peers_replace_locked(new_peers, new_count, &needs_cnt, &any_added);
            int cur_count = cdsm_peer_count;
            int cur_has_jeton = has_jeton;
            /* R-14 : copier l'IP minimale SOUS le verrou. La lire apres
               WRUNLOCK exposait un pointeur que le prochain scan peut
               liberer (meme famille que l'UAF de reelection). */
            if (cur_count > 0) {
                snprintf(min_copy, sizeof(min_copy), "%s", cdsm_peers[0].ip);
                have_min = 1;
            }
            CDSM_GLOBALS_WRUNLOCK();
            /* new_peers appartient désormais à la table globale (pas de free). */

            if (previous_count <= 1 && cur_count > 1 && cur_has_jeton) {
                snprintf(aux,sizeof(aux),"[scanlan.c] Pairs découverts (count=%d) -> passage initial du jeton\n", cur_count);
                Log(LOG_INFO,aux);
                release_jeton();
            }

            if (needs_cnt > 0) {
                /* On n'initialise jamais soi-même. */
                int eligible_immediate;
                CDSM_GLOBALS_RDLOCK();
                eligible_immediate = has_jeton ||
                    (local_ip_tmp && have_min && cur_count > 1 && strcmp(min_copy, local_ip_tmp) == 0);
                CDSM_GLOBALS_RDUNLOCK();

                for (int k = 0; k < needs_cnt; k++) {
                    if (!needs[k]) continue;   /* R-15 : strdup en echec */
                    if (local_ip_tmp && strcmp(needs[k], local_ip_tmp) == 0) { free(needs[k]); continue; }
                    snprintf(aux,sizeof(aux),"[scanlan.c] Pair à initialiser : %s\n", needs[k]);
                    Log(LOG_INFO,aux);
                    cdsm_enqueue_pending_init(needs[k]);
                    free(needs[k]);
                }
                if (eligible_immediate) cdsm_flush_pending_init();
            }
            free(needs);

            if (local_ip_tmp) free(local_ip_tmp);
            /* R-35 : la premiere lecture doit aussi etre sous `lock`.
               Sinon update_ips (ce thread) lit le champ pendant que
               cdsm_init l'ecrit sous le meme verrou : course TSan revelee
               par test_cleanup_global (scanlan.c:506 vs libcdsm.c:565). */
            pthread_mutex_lock(&shm_info->lock);
            if (!shm_info->first_scan_done) shm_info->first_scan_done = 1;
            pthread_mutex_unlock(&shm_info->lock);
        }

        // Pause avant la prochaine mise à jour
        unsigned int pause=10;// Mise à jour toutes les 10 secondes
        while (! shm_info->stop_thread && --pause ) sleep(1);
    }
    return NULL;
}
