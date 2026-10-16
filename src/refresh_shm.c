#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <semaphore.h>
#include <pthread.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "cdsm_common.h" /* macros IPS_* disponibles */
#include "cdsm_proto.h"

extern void Log(unsigned short int mode,char *message);
extern int establish_connection(connection_info_t* , const char* , int );
extern char *find_local_ip_in_network_cidr(const char *);
/* Verrou de la SHM : robuste au crash (D-5), remplace sem_wait/sem_post. */
extern int cdsm_shm_lock(cdsm_shm_info_t *);
extern int cdsm_shm_unlock(cdsm_shm_info_t *);
void* update_shm(void* ); 

//Globales
static __thread char buff[4096]; /* buffer de Logging thread-local */

// Prépare le socket d'écoute s'il n'est pas déjà créé
static int ensure_listener(cdsm_shm_info_t *shm_info) {
    if (shm_info->listener_fd > 0) return 0;
    int server_fd;
    struct sockaddr_in address;
    int opt = 1;
    char* local_ip = find_local_ip_in_network_cidr(cidr); // Récupération de l'IP

    if (!local_ip) {
        snprintf(buff,sizeof(buff), "[refresh_shm.c] Aucune IP trouvée pour le CIDR");
        Log(LOG_ERR,buff);
        return -1;
    }

    // Création du socket
    if ((server_fd = socket(AF_INET, SOCK_STREAM, 0)) == -1) {
        snprintf(buff,sizeof(buff), "[refresh_shm.c] Error socket : %s",strerror(errno));
        Log(LOG_ERR,buff);
        free(local_ip);
        return -1;
    }

    // Configuration de l'adresse
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    
    // Conversion de l'IP locale en format réseau
    if (inet_pton(AF_INET, local_ip, &address.sin_addr) != 1) {
        snprintf(buff,sizeof(buff), "[refresh_shm.c] Error inet_pton : %s",strerror(errno));
        Log(LOG_ERR,buff);
        free(local_ip);
        close(server_fd);
        return -1;
    }

    // Options du socket
    if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt))) {
        snprintf(buff,sizeof(buff), "[refresh_shm.c] Error setsockopt : %s",strerror(errno));
        Log(LOG_ERR,buff);
        free(local_ip);
        close(server_fd);
        return -1;
    }

    // Bind spécifique à l'interface
    if (bind(server_fd, (struct sockaddr*)&address, sizeof(address)) < 0) {
        snprintf(buff,sizeof(buff), "[refresh_shm.c] Error bind : %s",strerror(errno));
        Log(LOG_ERR,buff);
        free(local_ip);
        close(server_fd);
        return -1;
    }

    free(local_ip); // Libération de la mémoire

    // Mise en écoute des connexions entrantes
    if (listen(server_fd, 5) < 0) {
        snprintf(buff,sizeof(buff), "[refresh_shm.c] Error listen : %s",strerror(errno));
        Log(LOG_ERR,buff);
        close(server_fd);
        return -1;
    }

    int flags = fcntl(server_fd, F_GETFL, 0);
    fcntl(server_fd, F_SETFL, flags | O_NONBLOCK);
    shm_info->listener_fd = server_fd;
    snprintf(buff,sizeof(buff), "[refresh_shm.c] Listener prêt sur %d.",port);
    Log(LOG_INFO,buff);
    return 0;
}

static void close_listener(cdsm_shm_info_t *shm_info) {
    if (shm_info->listener_fd > 0) {
        close(shm_info->listener_fd);
        shm_info->listener_fd = -1;
    }
}


// Fonction exécutée par le thread pour mettre à jour la mémoire partagée sur les noeuds distants

void* update_shm(void* arg) {
    cdsm_shm_info_t* shm_info = (cdsm_shm_info_t*)arg;
    
    shm_info->listener_fd = -1;
    while (1) {
        // Vérification atomique de la condition de sortie
        pthread_mutex_lock(&shm_info->lock);
        if (shm_info->stop_thread) {
            pthread_mutex_unlock(&shm_info->lock);
            break;
        }
        pthread_mutex_unlock(&shm_info->lock);
        if (ensure_listener(shm_info) != 0) {
            sleep(1);
            continue;
        }
        fd_set rfds; FD_ZERO(&rfds); FD_SET(shm_info->listener_fd, &rfds);
        struct timeval tv; tv.tv_sec = 1; tv.tv_usec = 0; // réactivité rapide à l'arrêt
        int sel = select(shm_info->listener_fd + 1, &rfds, NULL, NULL, &tv);
        if (sel <= 0) continue; // timeout ou erreur (ignorée ici)
        if (shm_info->stop_thread) break;
        struct sockaddr_in addr; socklen_t alen = sizeof(addr);
        int cfd = accept(shm_info->listener_fd, (struct sockaddr*)&addr, &alen);
        if (cfd < 0) continue;
        void *payload = NULL; ssize_t rlen = cdsm_recv_block(cfd, &payload);
        close(cfd);
        if (rlen > 0) {
            size_t min_header = sizeof(unsigned long long) + sizeof(uint32_t) + sizeof(uint32_t) + CDSM_NONCE_WIRE_SIZE;
            if (rlen <= (ssize_t)min_header) {
                // trop court
            } else {
                unsigned char *ptr = (unsigned char*)payload;
                unsigned long long incoming_epoch; memcpy(&incoming_epoch, ptr, sizeof(unsigned long long)); ptr += sizeof(unsigned long long);
                uint32_t orig_size32; memcpy(&orig_size32, ptr, sizeof(uint32_t)); ptr += sizeof(uint32_t);
                uint32_t cipher_size32; memcpy(&cipher_size32, ptr, sizeof(uint32_t)); ptr += sizeof(uint32_t);
                unsigned char nonce[CDSM_NONCE_WIRE_SIZE]; memcpy(nonce, ptr, CDSM_NONCE_WIRE_SIZE); ptr += CDSM_NONCE_WIRE_SIZE;
                size_t remaining = (size_t)rlen - min_header;
                if (remaining != cipher_size32) {
                    // corruption taille
                } else if (cipher_size32 < CDSM_AES_TAG_SIZE) {
                    // trop court pour contenir un tag GCM
                } else if ((uint64_t)orig_size32 != (uint64_t)shm_info->shm_size) {
                    /* D-14 : orig_size est la taille SHM de l'emetteur. Taille
                       differente = structures applicatives differentes : la copie
                       tronquerait (emetteur plus grand) ou complerait au zero
                       (emetteur plus petit) SANS BRUIT — les deux noeuds croiraient
                       converger avec des layouts differents. On rejette avant meme
                       d'accepter l'epoch, et on journalise : l'operateur doit
                       aligner la taille SHM sur tous les noeuds.
                       Oracle : scenario S8 du harnais netns. */
                    snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Snapshot REJETE: taille SHM incompatible (recue=%u, locale=%zu) — aligner la taille SHM sur tous les noeuds (epoch=%llu)\n", orig_size32, shm_info->shm_size, (unsigned long long)incoming_epoch);
                    Log(LOG_ERR,buff);
                } else {
                    unsigned char *cipher_ptr = ptr;
                    int accept = 0;
                    pthread_mutex_lock(&shm_info->lock);
                    if (incoming_epoch > shm_info->shm_epoch) {
                        shm_info->shm_epoch = incoming_epoch; accept = 1;
                    } else if (incoming_epoch == shm_info->shm_epoch && !shm_info->shm_initialized) {
                        // Cas initial: accepter même epoch si nous n'avons encore aucun contenu significatif
                        accept = 1;
                    } else if (incoming_epoch < shm_info->shm_epoch && !shm_info->shm_initialized) {
                        // Epoch entrante plus faible mais nous ne sommes pas encore initialisés :
                        // on accepte pour permettre la synchronisation initiale (évite le blocage
                        // quand un pair a un epoch plus petit suite à un redémarrage avec epoch aléatoire).
                        shm_info->shm_epoch = incoming_epoch; accept = 1;
                    }
                    pthread_mutex_unlock(&shm_info->lock);
                    if (accept) {
                        unsigned char key[32], iv[CDSM_AES_GCM_IV_SIZE];
                        if (cdsm_derive_key(nonce, CDSM_NONCE_WIRE_SIZE, key) != 0 ||
                            cdsm_derive_iv(nonce, CDSM_NONCE_WIRE_SIZE, iv) != 0) {
                            snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Echec derivation cle (epoch=%llu)\n", (unsigned long long)incoming_epoch);
                            Log(LOG_ERR,buff);
                        } else {
                        size_t plain_len = (size_t)orig_size32;
                        unsigned char *plain = cdsm_decrypt_uncompress(cipher_ptr, cipher_size32, &plain_len, key, iv, (size_t)orig_size32);
                        if (plain && plain_len == (size_t)orig_size32) {
                            if (cdsm_shm_lock(shm_info) != 0) {
                                /* Le verrou est la seule chose qui empeche
                                   d'ecrire pendant que l'application ecrit :
                                   sans lui ce snapshot deviendrait une image
                                   dechiree partagee avec tout le cluster. On
                                   n'applique donc PAS.
                                   Residu assume : l'epoch a deja ete adoptee
                                   au bloc « accept », ce noeud annonce donc
                                   une epoch dont il n'a pas le contenu. On ne
                                   la remet pas en arriere — un rollback
                                   rouvrirait la porte aux snapshots plus
                                   anciens. Le prochain snapshot (epoch
                                   superieure) repartira de l'emetteur. */
                                snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Snapshot recu mais NON applique: verrou SHM indisponible (epoch=%llu)\n", (unsigned long long)incoming_epoch);
                                Log(LOG_ERR,buff);
                            } else {
                            size_t copy_len = plain_len < shm_info->shm_size ? plain_len : shm_info->shm_size;
                            memcpy(shm_info->shm_ptr, plain, copy_len);
                            if (copy_len < shm_info->shm_size) memset((unsigned char*)shm_info->shm_ptr + copy_len, 0, shm_info->shm_size - copy_len);
                            cdsm_shm_unlock(shm_info);
                            pthread_mutex_lock(&shm_info->lock);
                            if (!shm_info->shm_initialized) shm_info->shm_initialized = 1;
                            pthread_mutex_unlock(&shm_info->lock);
                            }
                            /*if (accept_equal_epoch_uninit) {
                                sprintf(buff,"[refresh_shm.c][recv] SHM initialisée (epoch identique=%llu accepté car local non initialisé, orig=%u, chiffré=%u, crc32=0x%08x)", (unsigned long long)incoming_epoch, orig_size32, cipher_size32, incoming_crc);
                                Log(LOG_INFO,buff);
                            else
                                sprintf(buff,"[refresh_shm.c][recv] SHM mise à jour (epoch=%llu, orig=%u, chiffré=%u, crc32=0x%08x)", (unsigned long long)incoming_epoch, orig_size32, cipher_size32, incoming_crc);
                                Log(LOG_INFO,buff);
			    }*/
                        } else {
                            snprintf(buff,sizeof(buff),"[refresh_shm.c][recv] Echec déchiffrement/décompression (epoch=%llu)", (unsigned long long)incoming_epoch);
                            Log(LOG_ERR,buff);
                        }
                        if (plain) free(plain);
                        }
                    } /*else {
                        sprintf(buff,"[refresh_shm.c][recv] SHM ignorée: epoch obsolète ou égale (reçue=%llu, locale=%llu)", (unsigned long long)incoming_epoch, (unsigned long long)shm_info->shm_epoch);
                    }*/
                }
            }
        }
        if (payload) free(payload);
    }
    close_listener(shm_info);
    return NULL;
}

