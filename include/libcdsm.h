#include <semaphore.h>


/* defines */
// Structure pour stocker les informations de la mémoire partagée
typedef struct {
    void* shm_ptr;         // Pointeur vers la mémoire partagée
    size_t shm_size;       // Taille de la mémoire partagée
    sem_t* shm_sem;        // Sémaphore pour synchroniser les accès
    pthread_t shm_thread;  // Thread pour les mises à jour
    int stop_thread;       // Flag pour arrêter le thread
} cdsm_shm_info_t;

/* funcs prototypes */
extern cdsm_shm_info_t* cdsm_init(const char * ,const char * ,int ,size_t );
extern void cdsm_cleanup(cdsm_shm_info_t*, const char * );
