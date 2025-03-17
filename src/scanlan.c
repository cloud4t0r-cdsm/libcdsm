#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include "cdsm_common.h"

#define LIBCDSM 

extern void Log(unsigned short int mode,char *message);
char aux[1024];
void* scan_port(void* );
void* update_ips(void*); 
char** generate_ips(const char *, int , int* ); 

// Structure pour passer les arguments aux threads
typedef struct {
    char ip[16];
    int port;
} scan_arg;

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

char** generate_ips(const char *cidr, int port, int* count) {
    char ip[16];
    char mask[4];
    sscanf(cidr, "%[^/]/%s", ip, mask);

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
    while (1) {
        char** new_ips = generate_ips(cidr, port, &count);
        if (new_ips) {
            // Libération de l'ancienne liste
            for (int i = 0; i < count; ++i) {
                free(open_ips[i]);
            }
            free(open_ips);

            // Mise à jour des variables globales
            open_ips = new_ips;
            printf("Liste des IPs mise à jour.\n");
        }

        // Pause avant la prochaine mise à jour
        sleep(60); // Mise à jour toutes les minutes
    }
}

