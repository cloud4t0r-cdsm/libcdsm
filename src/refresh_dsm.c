#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <semaphore.h>
#include <pthread.h>
#include <errno.h>
#include <zlib.h> // Pour le calcul du CRC32
#include "cdsm_common.h"


unsigned long calculate_crc32(const void *, size_t );
void* update_dsm(void* ); 


// Fonction pour calculer le checksum CRC32
unsigned long calculate_crc32(const void *data, size_t length) {
    return crc32(0, (const unsigned char *)data, length);
}

// Fonction exécutée par le thread pour mettre à jour la mémoire partagée sur les noeuds distants
void* update_dsm(void* arg) {
    cdsm_shm_info_t* shm_info = (cdsm_shm_info_t*) arg;

    unsigned long previous_crc = 0;
    while (!shm_info->stop_thread) {
        unsigned long current_crc = calculate_crc32(shm_info->shm_ptr, shm_info->shm_size);
        // Comparaison avec le checksum précédent
        if (current_crc != previous_crc) {
            printf("Changement détecté dans la mémoire partagée !\n");
            printf("Nouveau contenu : %s\n", shm_info->shm_ptr);
	    /* wait_for_jeton() */
	    /* send_shm_to_cluter_nodes(shm_info->shm_ptr, shm_info->shm_size);*/
            previous_crc = current_crc;
        }
        // Pause pour éviter de consommer trop de CPU
        usleep(100000); // 100 ms
    }

    return NULL;
}


