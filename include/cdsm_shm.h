// Structure pour stocker les informations de la mémoire partagée
typedef struct {
    void* shm_ptr;         // Pointeur vers la mémoire partagée
    size_t shm_size;       // Taille de la mémoire partagée
    sem_t* shm_sem;        // Sémaphore pour synchroniser les accès
    pthread_t shm_thread;  // Thread pour les mises à jour dsm
    pthread_t shm_thread2;  // Thread pour les mises à jour shm
    pthread_t shm_thread3;  // Thread pour les mises à jour des ips des noeuds du cluster
    pthread_t token_thread; // Thread listener jeton
    pthread_mutex_t lock;
    volatile int stop_thread;       // Flag pour arrêter le thread
    int listener_fd;       // Socket d'écoute pour réception SHM
    int token_listener_fd; // Socket d'écoute pour jeton
} cdsm_shm_info_t;
