#include <semaphore.h>
/* funcs prototypes */
char **generate_ips(const char *, int, int*);

/* defines */
// Structure pour stocker les informations de la mémoire partagée
typedef struct {
    void* shm_ptr;         // Pointeur vers la mémoire partagée
    size_t shm_size;       // Taille de la mémoire partagée
    sem_t* shm_sem;        // Sémaphore pour synchroniser les accès
    pthread_t shm_thread;  // Thread pour les mises à jour
    int stop_thread;       // Flag pour arrêter le thread
} cdsm_shm_info_t;

