#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <errno.h>
#include <pthread.h>
#include "cdsm_common.h"

#define LIBCDSM 

extern void Log(unsigned short int mode,char *message);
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

char** generate_ips(const char *net_cidr, int port, int* count) {
    char ip[16];
    char mask[4];
    sscanf(net_cidr, "%[^/]/%s", ip, mask);

    int first_byte, second_byte, third_byte, fourth_byte;
    int cidr_mask = atoi(mask);

    sscanf(ip, "%d.%d.%d.%d", &first_byte, &second_byte, &third_byte, &fourth_byte);

    // Calcul du premier et dernier IP
    int first_ip = (first_byte << 24) + (second_byte << 16) + (third_byte << 8) + (fourth_byte & ((1 << (32 - cidr_mask)) - 1));
    int last_ip = (first_byte << 24) + (second_byte << 16) + (third_byte << 8) + ((1 << (32 - cidr_mask)) - 1);

    pthread_t* threads = malloc((last_ip - first_ip + 1) * sizeof(pthread_t));
    void** results = malloc((last_ip - first_ip + 1) * sizeof(void*));
    int thread_count = 0;

    Log(LOG_INFO|LOG_STD,"Start of lan network scan for cluster members.");

    for (int i = first_ip; i <= last_ip; i++) {
        char current_ip[16];
        sprintf(current_ip, "%d.%d.%d.%d",
                (i >> 24) & 0xFF,
                (i >> 16) & 0xFF,
                (i >> 8) & 0xFF,
                i & 0xFF);

        scan_arg* arg = malloc(sizeof(scan_arg));
        strcpy(arg->ip, current_ip);
        arg->port = port;

        pthread_t thread;
        int err = pthread_create(&thread, NULL, scan_port, arg);
        if (err != 0) {
            perror("pthread_create");
	    Log(LOG_ERR|LOG_STR,"Erreur de creation thread dans generate_ips");
            free(arg); // Libérer la mémoire en cas d'erreur
            continue;
        }

        threads[thread_count] = thread;
        results[thread_count] = NULL; // Initialiser le résultat à NULL
        thread_count++;
    }

    // Attendre la fin de tous les threads
    for (int i = 0; i < thread_count; i++) {
        pthread_join(threads[i], &results[i]);
    }

    // Compter les IP ouvertes et allouer le tableau
    int open_count = 0;
    for (int i = 0; i < thread_count; i++) {
        if (results[i] != NULL) {
            open_count++;
        }
    }

    char** open_ips = malloc(open_count * sizeof(char*));
    int j = 0;
    for (int i = 0; i < thread_count; i++) {
        if (results[i] != NULL) {
            scan_arg* arg = (scan_arg*)results[i];
            open_ips[j] = strdup(arg->ip); // Dupliquer la chaîne pour la stocker
            sprintf(aux,"found cdsm cluster ip : [%s] ",open_ips[j]);
	    Log(LOG_INFO|LOG_STD,aux);
            free(arg); // Libérer l'argument
            j++;
        }
    }

    free(threads);
    free(results);

    *count = open_count;

    Log(LOG_INFO|LOG_STD,"End of lan network scan for cluster members.");
    return open_ips;
}

void* update_ips(void* arg) {
    cdsm_shm_info_t* shm_info = (cdsm_shm_info_t*) arg;
    unsigned int old_count=count;
    while (! shm_info->stop_thread) {
        char** new_ips = generate_ips(cidr, port, &count);
        if (new_ips) {
            // Libération de l'ancienne liste
            if (open_ips){
               for (int i = 0; i < old_count; ++i) free(open_ips[i]);
               free(open_ips);
	    }
            // Mise à jour des variables globales
            open_ips = new_ips;
            printf("Liste des IPs mise à jour.\n");
        }

        // Pause avant la prochaine mise à jour
        unsigned int pause=20;// Mise à jour toutes les 20 secondes	
        while (! shm_info->stop_thread && --pause ) sleep(1); 
    }
}

