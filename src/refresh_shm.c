#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <semaphore.h>
#include <pthread.h>
#include <errno.h>
#include "cdsm_common.h"


void* update_shm(void* ); 



// Fonction exécutée par le thread pour mettre à jour la mémoire partagée sur les noeuds distants
void* update_shm(void* arg) {
    cdsm_shm_info_t* shm_info = (cdsm_shm_info_t*) arg;
    void* new_shm_ptr;         // Pointeur vers la mémoire partagée
    while (!shm_info->stop_thread) {
	/* receive_shm_from_cluter_nodes(new_shm_ptr,shm_info->shm_size); */ 
	memcpy(shm_info->shm_ptr,new_shm_ptr, shm_info->shm_size);
        // Pause pour éviter de consommer trop de CPU
        /* usleep(100000); // 100 ms pas forcement necessaire si receive() bloquant ... */
    }

    return NULL;
}


