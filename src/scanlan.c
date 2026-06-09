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
#include <time.h>
#include "cdsm_common.h"
#include "cdsm_proto.h"
#include "cdsm_crypto.h"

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

/* Comparateur pour tri lexicographique des pointeurs d'IP */
static int cmp_ip_ptr(const void *a, const void *b) {
    const char *const *ia = (const char *const *)a;
    const char *const *ib = (const char *const *)b;
    return strcmp(*ia, *ib);
}

extern void Log(unsigned short int mode,char *message);
extern int has_jeton;
extern void release_jeton();
extern int establish_connection(connection_info_t* , const char* , int );
extern void cdsm_flush_pending_init();
extern const char *token;
static __thread char aux[4096]; /* buffer de log thread-local */
void* update_ips(void*);
char** generate_ips(const char *, int , int* );
char *find_local_ip_in_network_cidr(const char *);

/* Contexte partagé par les workers du pool de scan */
typedef struct {
    uint32_t base;            /* adresse réseau (host order) */
    uint32_t total;           /* nombre d'adresses à scanner */
    int      port;            /* port cluster (handshake = port+1) */
    int      timeout_ms;      /* timeout connect non bloquant */
    uint32_t next;            /* prochain index à traiter (protégé par mtx) */
    pthread_mutex_t mtx;
    char   **found;           /* IPs validées (dimensionné à total) */
    int      found_count;     /* protégé par mtx */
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
    int prefixe = atoi(barre + 1);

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

    // Parcours des interfaces
    if (getifaddrs(&interfaces) == -1) {
        perror("Erreur getifaddrs");
	Log(LOG_ERR,"Erreur recuperation des interfaces réseau");
        return NULL;
    }

    for (iface = interfaces; iface; iface = iface->ifa_next) {
        if (!iface->ifa_addr || iface->ifa_addr->sa_family != AF_INET)
            continue;

        struct sockaddr_in *adresse = (struct sockaddr_in*)iface->ifa_addr;
        uint32_t partie_interface = adresse->sin_addr.s_addr & masque_reseau;

        if (partie_interface == partie_reseau) {
            ip_trouvee = strdup(inet_ntoa(adresse->sin_addr));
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
    int prefix = atoi(slash + 1);
    if (prefix < 0 || prefix > 32) return -1;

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
   Retourne 1 si l'IP est un pair valide, 0 sinon. */
static int probe_ip(const char *ip, int port, int timeout_ms) {
    if (!token) return 0;
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock == -1) {
        sprintf(aux,"[scanlan.c] Erreur socket pour %s\n", ip);
        Log(LOG_ERR,aux);
        return 0;
    }

    struct sockaddr_in serv_addr;
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port   = htons(port + 1); /* handshake sur port+1 */
    if (inet_pton(AF_INET, ip, &serv_addr.sin_addr) <= 0) { close(sock); return 0; }

    if (connect_timeout(sock, &serv_addr, timeout_ms) != 0) { close(sock); return 0; }

    /* Timeouts read/write pour ne pas bloquer après connexion */
    struct timeval tv;
    tv.tv_sec  = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    if (tv.tv_sec == 0 && tv.tv_usec == 0) tv.tv_sec = 2; /* plancher de sécurité */
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof tv);

    /* Envoi du nonce (16 octets) */
    unsigned char nonce[16];
    for (int i=0;i<16;i++) nonce[i] = (unsigned char)(rand() & 0xFF);
    size_t sent = 0;
    while (sent < sizeof(nonce)) {
        ssize_t w = write(sock, nonce+sent, sizeof(nonce)-sent);
        if (w <= 0) { close(sock); return 0; }
        sent += (size_t)w;
    }

    /* Réception du hash distant (32 octets) */
    unsigned char rhash[32]; unsigned char *pr = rhash; size_t need = sizeof(rhash);
    while (need > 0) {
        ssize_t rr = read(sock, pr, need);
        if (rr <= 0) { close(sock); return 0; }
        pr += rr; need -= (size_t)rr;
    }
    close(sock);

    unsigned char lhash[32];
    if (cdsm_sha256_nonce_token(nonce, sizeof(nonce), token, lhash) != 0) return 0;
    return (memcmp(lhash, rhash, 32) == 0) ? 1 : 0;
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
        if (probe_ip(ip, c->port, c->timeout_ms)) {
            pthread_mutex_lock(&c->mtx);
            c->found[c->found_count++] = strdup(ip);
            pthread_mutex_unlock(&c->mtx);
        }
    }
    return NULL;
}

char** generate_ips(const char *net_cidr, int port, int* count) {
    static int seeded = 0;
    if (!seeded) { srand((unsigned int)time(NULL) ^ getpid()); seeded = 1; }

    int max_hosts  = env_int("CDSM_SCAN_MAX_HOSTS", CDSM_SCAN_MAX_HOSTS_DEFAULT, 1);
    int workers    = env_int("CDSM_SCAN_WORKERS", CDSM_SCAN_WORKERS_DEFAULT, 1);
    int timeout_ms = env_int("CDSM_CONNECT_TIMEOUT_MS", CDSM_CONNECT_TIMEOUT_MS_DEFAULT, 1);

    uint32_t base = 0, total = 0;
    int rc = parse_cidr(net_cidr, &base, &total, (uint32_t)max_hosts);
    if (rc != 0) {
        if (rc == -2) {
            sprintf(aux,"[scanlan.c] Plage CIDR trop large (> %d adresses, CDSM_SCAN_MAX_HOSTS) -> scan refusé\n", max_hosts);
            Log(LOG_ERR,aux);
        } else {
            Log(LOG_ERR,"[scanlan.c] CIDR invalide -> scan impossible");
        }
        *count = 0;
        return NULL;
    }

    scan_ctx_t c;
    c.base = base; c.total = total; c.port = port;
    c.timeout_ms = timeout_ms; c.next = 0; c.found_count = 0;
    pthread_mutex_init(&c.mtx, NULL);
    c.found = malloc((size_t)total * sizeof(char*));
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
    int started = 0;
    for (int i = 0; i < nworkers; i++) {
        if (pthread_create(&th[i], NULL, scan_worker, &c) != 0) {
            Log(LOG_ERR, "Erreur creation thread scan");
            continue;
        }
        started++;
    }
    for (int i = 0; i < started; i++) pthread_join(th[i], NULL);
    Log(LOG_INFO, "End of lan network scan for cluster members.");

    free(th);
    *count = c.found_count;
    pthread_mutex_destroy(&c.mtx);
    return c.found;
}

void* update_ips(void* arg) {
    cdsm_shm_info_t* shm_info = (cdsm_shm_info_t*) arg;

    CDSM_GLOBALS_RDLOCK();
    unsigned int old_count=count;
    CDSM_GLOBALS_RDUNLOCK();

    while (! shm_info->stop_thread) {
        int new_count = 0;
        char** new_ips = generate_ips(cidr, port, &new_count);
        if (new_ips) {
            /* Prendre le verrou en écriture pour remplacer open_ips/count */
            CDSM_GLOBALS_WRLOCK();
            unsigned int previous_count = count;

            // Déterminer les nouvelles IP ajoutées (avant libération de l'ancienne liste)
            char **added = NULL; int added_cnt = 0;
            char *local_ip_tmp = find_local_ip_in_network_cidr(cidr);
            if (open_ips && old_count > 0) {
                added = malloc(new_count * sizeof(char*));
                for (int i=0;i<new_count;i++) {
                    int found = 0;
                    for (int j=0;j<(int)old_count;j++) {
                        if (strcmp(new_ips[i], open_ips[j])==0) { found = 1; break; }
                    }
                    if (!found) {
                        if (local_ip_tmp && strcmp(new_ips[i], local_ip_tmp)==0) continue;
                        added[added_cnt++] = new_ips[i];
                    }
                }
            }
            // Libération de l'ancienne liste
            if (open_ips){
               for (int i = 0; i < (int)old_count; ++i) free(open_ips[i]);
               free(open_ips);
	    }
            // Mise à jour des variables globales (sous wrlock)
            open_ips = new_ips;
            count = new_count;
            if (count > 1) qsort(open_ips, count, sizeof(char*), cmp_ip_ptr);
            old_count = count;
            CDSM_GLOBALS_WRUNLOCK();

            extern void cdsm_notify_iplist_updated();
            cdsm_notify_iplist_updated();

            // Ensemencement du jeton si nous étions seuls et que des pairs apparaissent
            CDSM_GLOBALS_RDLOCK();
            int cur_count = count;
            int cur_has_jeton = has_jeton;
            CDSM_GLOBALS_RDUNLOCK();

            if (previous_count <= 1 && cur_count > 1 && cur_has_jeton) {
               sprintf(aux,"[scanlan.c] Pairs découverts (count=%u) -> passage initial du jeton\n", cur_count);
	       Log(LOG_INFO,aux);
               release_jeton();
            }
            // Ajout des nouveaux noeuds dans la file d'attente d'initialisation
            if (added_cnt > 0) {
                int eligible_immediate = 0;

                CDSM_GLOBALS_RDLOCK();
                if (has_jeton) eligible_immediate = 1;
                else if (count > 1) {
                    if (open_ips && open_ips[0] && local_ip_tmp && strcmp(open_ips[0], local_ip_tmp)==0) eligible_immediate = 1;
                }
                CDSM_GLOBALS_RDUNLOCK();
                // Vérifier contenu SHM non vide (au moins un octet != 0) avant d'envoyer
                int shm_non_vide = 0;
                if (shm_info->shm_ptr && shm_info->shm_size > 0) {
                    unsigned char *p = (unsigned char*)shm_info->shm_ptr;
                    for (size_t bi=0; bi < shm_info->shm_size; ++bi) { if (p[bi] != 0) { shm_non_vide = 1; break; } }
                }
                /* Nouvelle politique: ENVOI SYSTEMATIQUE d'un snapshot (vide si nécessaire) pour débloquer les entrants. */
                for (int k=0;k<added_cnt;k++) {
                    extern void cdsm_enqueue_pending_init(const char *ip);
                    cdsm_enqueue_pending_init(added[k]);
                }
                if (eligible_immediate) {
                    /* Si nous avons déjà le jeton (ou IP minimale) flush immédiatement, même si SHM vide -> snapshot vide */
                    cdsm_flush_pending_init();
                }
                if (added) free(added);
            } else if (added) free(added);
            if (local_ip_tmp) free(local_ip_tmp);
            if (!shm_info->first_scan_done) {
                pthread_mutex_lock(&shm_info->lock);
                if (!shm_info->first_scan_done) shm_info->first_scan_done = 1;
                pthread_mutex_unlock(&shm_info->lock);
            }
        }

        // Pause avant la prochaine mise à jour
        unsigned int pause=10;// Mise à jour toutes les 10 secondes
        while (! shm_info->stop_thread && --pause ) sleep(1);
    }
    return NULL;
}
