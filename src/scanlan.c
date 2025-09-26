#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/time.h>
#include <ifaddrs.h>
#include <errno.h>
#include <pthread.h>
#include <stddef.h>
#include <openssl/sha.h>
#include <time.h>
#include "cdsm_common.h"
#include "cdsm_proto.h"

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
char aux[4096];
void* scan_port(void* );
void* update_ips(void*); 
char** generate_ips(const char *, int , int* ); 
char *find_local_ip_in_network_cidr(const char *);

// Structure pour passer les arguments aux threads
typedef struct {
    char ip[16];
    int port;
} scan_arg;

char *find_local_ip_in_network_cidr(const char *lan_cidr)
{
    struct ifaddrs *interfaces, *iface;
    char *ip_trouvee = NULL;
    char copie_cidr[64];
    struct in_addr reseau_cidr;
    uint32_t masque_reseau;

    // Copie et découpage du CIDR
    strncpy(copie_cidr, lan_cidr, sizeof(copie_cidr)-1);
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


extern const char *token;

void* scan_port(void* arg) {
    scan_arg* sarg = (scan_arg*)arg;
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock == -1) {
        perror("socket");
        sprintf(aux,"[scanlan.c] Erreur socket pour %s\n", sarg->ip);
	Log(LOG_ERR,aux);
        free(arg); // N'oubliez pas de libérer la mémoire
        return NULL;
    }

    struct sockaddr_in serv_addr;
    serv_addr.sin_family = AF_INET;
    /* Handshake sur port+1 pour validation token */
    serv_addr.sin_port = htons(sarg->port + 1);

    if (inet_pton(AF_INET, sarg->ip, &serv_addr.sin_addr) <= 0) {
        perror("inet_pton");
        sprintf(aux,"[scanlan.c] Erreur inet_pton pour %s\n", sarg->ip);
	Log(LOG_ERR,aux);
        close(sock);
        free(arg); // N'oubliez pas de libérer la mémoire
        return NULL;
    }

    struct timeval tv;
    tv.tv_sec = 2; // Timeout de 2 secondes
    tv.tv_usec = 0;

    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof tv);

    int result = connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr));
    if (result != 0) { close(sock); free(arg); return NULL; }
    if (!token) { close(sock); free(arg); return NULL; }
    /* Handshake v2: envoyer nonce 16 octets, recevoir SHA256(nonce||token) */
    unsigned char nonce[16];
    for (int i=0;i<16;i++) nonce[i] = (unsigned char)(rand() & 0xFF);
    size_t sent = 0; while (sent < sizeof(nonce)) { ssize_t w = write(sock, nonce+sent, sizeof(nonce)-sent); if (w <= 0) { close(sock); free(arg); return NULL; } sent += (size_t)w; }
    unsigned char rhash[32]; unsigned char *pr = rhash; size_t need = sizeof(rhash);
    while (need > 0) {
        ssize_t rr = read(sock, pr, need);
        if (rr <= 0) { close(sock); free(arg); return NULL; }
        pr += rr; need -= (size_t)rr;
    }
    close(sock);
    /* Recalcul local */
    unsigned char lhash[32];
    SHA256_CTX ctx; SHA256_Init(&ctx);
    SHA256_Update(&ctx, nonce, sizeof(nonce));
    SHA256_Update(&ctx, token, strlen(token));
    SHA256_Final(lhash, &ctx);
    if (memcmp(lhash, rhash, 32)==0) {
        return sarg; /* token validé */
    }
    free(arg); return NULL;
}

static void build_ip_range(const char *net_cidr, int *first_ip, int *last_ip) {
    char ip[16]; char mask[4];
    sscanf(net_cidr, "%[^/]/%s", ip, mask);
    int first_byte, second_byte, third_byte, fourth_byte;
    int cidr_mask = atoi(mask);
    sscanf(ip, "%d.%d.%d.%d", &first_byte, &second_byte, &third_byte, &fourth_byte);
    *first_ip = (first_byte << 24) + (second_byte << 16) + (third_byte << 8) + (fourth_byte & ((1 << (32 - cidr_mask)) - 1));
    *last_ip  = (first_byte << 24) + (second_byte << 16) + (third_byte << 8) + ((1 << (32 - cidr_mask)) - 1);
}

static int launch_scan_threads(int first_ip, int last_ip, int port, pthread_t **threads_out, void ***results_out) {
    int total = last_ip - first_ip + 1;
    pthread_t *threads = malloc(total * sizeof(pthread_t));
    void **results = malloc(total * sizeof(void*));
    int thread_count = 0;
    for (int i = first_ip; i <= last_ip; i++) {
        char current_ip[16];
        sprintf(current_ip, "%d.%d.%d.%d", (i>>24)&0xFF, (i>>16)&0xFF, (i>>8)&0xFF, i & 0xFF);
        scan_arg *arg = malloc(sizeof(scan_arg));
        strcpy(arg->ip, current_ip); arg->port = port;
        if (pthread_create(&threads[thread_count], NULL, scan_port, arg) != 0) {
            perror("pthread_create"); Log(LOG_ERR, "Erreur creation thread scan"); free(arg); continue; }
        results[thread_count] = NULL; thread_count++;
    }
    *threads_out = threads; *results_out = results; return thread_count;
}

static char **collect_results(pthread_t *threads, void **results, int thread_count, int *open_count) {
    for (int i=0;i<thread_count;i++) pthread_join(threads[i], &results[i]);
    int count_open = 0; for (int i=0;i<thread_count;i++) if (results[i]) count_open++;
    char **open_ips = malloc(count_open * sizeof(char*));
    int j=0; for (int i=0;i<thread_count;i++) if (results[i]) { 
	    scan_arg *arg=(scan_arg*)results[i];
	    open_ips[j]=strdup(arg->ip);
	    /*sprintf(aux,"[scanlan.c] found cdsm cluster ip : [%s] ",open_ips[j]);
	      Log(LOG_INFO,aux);i*/
	    free(arg);
	    j++;
            }
    *open_count = count_open;
    return open_ips;
}

char** generate_ips(const char *net_cidr, int port, int* count) {
    static int seeded = 0; if (!seeded) { srand((unsigned int)time(NULL) ^ getpid()); seeded = 1; }
    int first_ip, last_ip; build_ip_range(net_cidr, &first_ip, &last_ip);
    pthread_t *threads; void **results;
    Log(LOG_INFO, "Start of lan network scan for cluster members.");
    int thread_count = launch_scan_threads(first_ip, last_ip, port, &threads, &results);
    int open_count; char **open_ips = collect_results(threads, results, thread_count, &open_count);
    free(threads); free(results);
    *count = open_count;
    Log(LOG_INFO, "End of lan network scan for cluster members.");
    return open_ips;
}

void* update_ips(void* arg) {
    cdsm_shm_info_t* shm_info = (cdsm_shm_info_t*) arg;
    unsigned int old_count=count;
    while (! shm_info->stop_thread) {
        unsigned int previous_count = count; /* capture avant scan */
        char** new_ips = generate_ips(cidr, port, &count);
        if (new_ips) {
            // Déterminer les nouvelles IP ajoutées (avant libération de l'ancienne liste)
            char **added = NULL; int added_cnt = 0;
            char *local_ip_tmp = find_local_ip_in_network_cidr(cidr);
            if (open_ips && old_count > 0) {
                added = malloc(count * sizeof(char*));
                for (int i=0;i<count;i++) {
                    int found = 0;
                    for (int j=0;j<old_count;j++) {
                        if (strcmp(new_ips[i], open_ips[j])==0) { found = 1; break; }
                    }
                    if (!found) {
                        if (local_ip_tmp && strcmp(new_ips[i], local_ip_tmp)==0) continue; /* ne pas s'ajouter soi-même */
                        added[added_cnt++] = new_ips[i];
                    }
                }
            } else if (count > 0) {
                // Cas: premier scan de CE processus. Il vient d'arriver, il ne doit PAS initialiser les autres.
                // -> Ne rien mettre dans added (les autres le verront sur leur prochain scan et l'initialiseront).
            }
            // Libération de l'ancienne liste
            if (open_ips){
               for (int i = 0; i < old_count; ++i) free(open_ips[i]);
               free(open_ips);
	    }
            // Mise à jour des variables globales
            open_ips = new_ips;
            // Tri lexicographique déterministe de l'anneau via qsort
            if (count > 1) qsort(open_ips, count, sizeof(char*), cmp_ip_ptr);
            extern void cdsm_notify_iplist_updated();
            cdsm_notify_iplist_updated();
            old_count = count; /* synchroniser pour prochaine libération */
            // Ensemencement du jeton si nous étions seuls et que des pairs apparaissent
            if (previous_count <= 1 && count > 1 && has_jeton) {
               sprintf(aux,"[scanlan.c] Pairs découverts (count=%u) -> passage initial du jeton\n", count);
	       Log(LOG_INFO,aux);
               release_jeton();
            }
            // Ajout des nouveaux noeuds dans la file d'attente d'initialisation (flush plus tard si pas le jeton)
            if (added_cnt > 0) {
                int eligible_immediate = 0;
                if (has_jeton) eligible_immediate = 1;
                else if (count > 1) {
                    // Vérifier si nous serions élu (IP minimale) => alors on peut pousser immédiatement pour accélérer
                    if (open_ips && open_ips[0] && local_ip_tmp && strcmp(open_ips[0], local_ip_tmp)==0) eligible_immediate = 1;
                }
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
}

