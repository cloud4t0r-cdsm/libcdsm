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
char aux[1024];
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


void* scan_port(void* arg) {
    scan_arg* sarg = (scan_arg*)arg;
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock == -1) {
        perror("socket");
        sprintf(aux,"Erreur socket pour %s\n", sarg->ip);
	Log(LOG_ERR|LOG_STR,aux);
        free(arg); // N'oubliez pas de libérer la mémoire
        return NULL;
    }

    struct sockaddr_in serv_addr;
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(sarg->port);

    if (inet_pton(AF_INET, sarg->ip, &serv_addr.sin_addr) <= 0) {
        perror("inet_pton");
        sprintf(aux,"Erreur inet_pton pour %s\n", sarg->ip);
	Log(LOG_ERR|LOG_STR,aux);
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
    close(sock); // Fermer le socket quoi qu'il arrive

    if (result == 0) {
        // Signaler que l'IP est ouverte
        return sarg; // Retourner l'argument pour indiquer que l'IP est ouverte
    } else {
        free(arg); // Libérer la mémoire si l'IP n'est pas ouverte
        return NULL;
    }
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
            perror("pthread_create"); Log(LOG_ERR|LOG_STR, "Erreur creation thread scan"); free(arg); continue; }
        results[thread_count] = NULL; thread_count++;
    }
    *threads_out = threads; *results_out = results; return thread_count;
}

static char **collect_results(pthread_t *threads, void **results, int thread_count, int *open_count) {
    for (int i=0;i<thread_count;i++) pthread_join(threads[i], &results[i]);
    int count_open = 0; for (int i=0;i<thread_count;i++) if (results[i]) count_open++;
    char **open_ips = malloc(count_open * sizeof(char*));
    int j=0; for (int i=0;i<thread_count;i++) if (results[i]) { scan_arg *arg=(scan_arg*)results[i]; open_ips[j]=strdup(arg->ip); sprintf(aux,"found cdsm cluster ip : [%s] ",open_ips[j]); Log(LOG_INFO|LOG_STD,aux); free(arg); j++; }
    *open_count = count_open; return open_ips;
}

char** generate_ips(const char *net_cidr, int port, int* count) {
    int first_ip, last_ip; build_ip_range(net_cidr, &first_ip, &last_ip);
    pthread_t *threads; void **results;
    Log(LOG_INFO|LOG_STD, "Start of lan network scan for cluster members.");
    int thread_count = launch_scan_threads(first_ip, last_ip, port, &threads, &results);
    int open_count; char **open_ips = collect_results(threads, results, thread_count, &open_count);
    free(threads); free(results);
    *count = open_count;
    Log(LOG_INFO|LOG_STD, "End of lan network scan for cluster members.");
    return open_ips;
}

void* update_ips(void* arg) {
    cdsm_shm_info_t* shm_info = (cdsm_shm_info_t*) arg;
    unsigned int old_count=count;
    while (! shm_info->stop_thread) {
        unsigned int previous_count = count; /* capture avant scan */
        int new_count = 0;
        char** new_ips = generate_ips(cidr, port, &new_count);
        pthread_rwlock_rdlock(&ips_rwlock);
        unsigned int snapshot_old_count = count; /* existing global count for diff */
        char **snapshot_open_ips = open_ips;
        pthread_rwlock_unlock(&ips_rwlock);
        if (new_ips) {
            // Déterminer les nouvelles IP ajoutées (avant libération de l'ancienne liste)
            char **added = NULL; int added_cnt = 0;
            char *local_ip_tmp = find_local_ip_in_network_cidr(cidr);
            if (snapshot_open_ips && snapshot_old_count > 0) {
                added = malloc(new_count * sizeof(char*));
                for (int i=0;i<new_count;i++) {
                    int found = 0;
                    for (int j=0;j<snapshot_old_count;j++) {
                        if (strcmp(new_ips[i], snapshot_open_ips[j])==0) { found = 1; break; }
                    }
                    if (!found) {
                        if (local_ip_tmp && strcmp(new_ips[i], local_ip_tmp)==0) continue; /* ne pas s'ajouter soi-même */
                        added[added_cnt++] = new_ips[i];
                    }
                }
            } else if (new_count > 0) {
                // Cas: premier scan de CE processus. Il vient d'arriver, il ne doit PAS initialiser les autres.
                // -> Ne rien mettre dans added (les autres le verront sur leur prochain scan et l'initialiseront).
            }
            // Mise à jour atomique protégée par write lock
            pthread_rwlock_wrlock(&ips_rwlock);
            char **old_list = open_ips; int old_list_count = count;
            open_ips = new_ips; count = new_count;
            if (count > 1) qsort(open_ips, count, sizeof(char*), cmp_ip_ptr);
            pthread_rwlock_unlock(&ips_rwlock);
            // Libération en dehors de la section critique
            if (old_list){
               for (int i = 0; i < old_list_count; ++i) free(old_list[i]);
               free(old_list);
            }
            printf("Liste des IPs mise à jour (triée).\n");
            old_count = new_count; /* synchroniser pour prochaine libération */
            // Ensemencement du jeton si nous étions seuls et que des pairs apparaissent
            if (previous_count <= 1 && new_count > 1 && has_jeton) {
                printf("[jeton] Pairs découverts (count=%u) -> passage initial du jeton\n", new_count);
                release_jeton();
            }
            // Ajout des nouveaux noeuds dans la file d'attente d'initialisation (flush plus tard si pas le jeton)
            if (added_cnt > 0) {
                int eligible_immediate = 0;
                if (has_jeton) eligible_immediate = 1;
                else if (new_count > 1) {
                    // Vérifier si nous serions élu (IP minimale) => alors on peut pousser immédiatement pour accélérer
                    pthread_rwlock_rdlock(&ips_rwlock);
                    if (open_ips && open_ips[0] && local_ip_tmp && strcmp(open_ips[0], local_ip_tmp)==0) eligible_immediate = 1;
                    pthread_rwlock_unlock(&ips_rwlock);
                }
                // Vérifier contenu SHM non vide (au moins un octet != 0) avant d'envoyer
                int shm_non_vide = 0;
                if (shm_info->shm_ptr && shm_info->shm_size > 0) {
                    unsigned char *p = (unsigned char*)shm_info->shm_ptr;
                    for (size_t bi=0; bi < shm_info->shm_size; ++bi) { if (p[bi] != 0) { shm_non_vide = 1; break; } }
                }
                if (shm_non_vide) {
                    for (int k=0;k<added_cnt;k++) {
                        extern void cdsm_enqueue_pending_init(const char *ip);
                        cdsm_enqueue_pending_init(added[k]);
                    }
                    if (eligible_immediate) {
                        cdsm_flush_pending_init();
                    }
                } else {
                    // SHM vide: ne pas encore enregistrer les nouveaux noeuds, ils seront ajoutés lors de la première modification
                    /* printf("[init-queue] Ajout différé (%d noeuds) car SHM vide\n", added_cnt); */
                }
                if (added) free(added);
            } else if (added) free(added);
            if (local_ip_tmp) free(local_ip_tmp);
        }

        // Pause avant la prochaine mise à jour
        unsigned int pause=20;// Mise à jour toutes les 20 secondes 
        while (! shm_info->stop_thread && --pause ) sleep(1); 
    }
}

