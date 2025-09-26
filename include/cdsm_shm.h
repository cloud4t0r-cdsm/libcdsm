// Structure pour stocker les informations de la mémoire partagée
#ifndef CDSM_SHM_H
#define CDSM_SHM_H
#include <pthread.h>
#include <semaphore.h>
typedef struct {
    void* shm_ptr;         // Pointeur vers la mémoire partagée
    size_t shm_size;       // Taille de la mémoire partagée
    sem_t* shm_sem;        // Sémaphore pour synchroniser les accès
    pthread_t shm_thread;  // Thread pour les mises à jour dsm
    pthread_t shm_thread2;  // Thread pour les mises à jour shm
    pthread_t shm_thread3;  // Thread pour les mises à jour des ips des noeuds du cluster
    pthread_t token_thread; // Thread listener jeton
    pthread_t handshake_thread; // Thread listener handshake token discovery
    pthread_mutex_t lock;
    volatile int stop_thread;       // Flag pour arrêter le thread
    int listener_fd;       // Socket d'écoute pour réception SHM
    int token_listener_fd; // Socket d'écoute pour jeton
    int handshake_listener_fd; // Socket d'écoute pour handshake (validation token)
    /* File d'attente d'initialisation des nouveaux noeuds (SHM à pousser) */
    char **pending_init;          // tableau d'IPs à initialiser
    int pending_init_count;       // nombre d'entrées utilisées
    int pending_init_capacity;    // capacité allouée
    unsigned long long shm_epoch; // numéro de version/epoch de la SHM
    int initial_populate_done;    // flag: envoi initial aux pairs déjà présents effectué
    int shm_initialized;          // flag: contenu significatif déjà appliqué (local ou distant)
    int first_scan_done; /* marque la complétion du premier scan réseau */
} cdsm_shm_info_t;

#endif // CDSM_SHM_H
