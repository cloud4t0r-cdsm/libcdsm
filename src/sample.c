#include <stdio.h>
#include <stdlib.h>
#include "libcdsm.h"


int main(int argc, char *argv[]) {
    if (argc != 3) {
        printf("Usage: %s <cidr> <port>\n", argv[0]);
        return 1;
    }
    char *ctoken = { "AEXYZ345678B" };
    const char *ccidr = argv[1];
    int cport = atoi(argv[2]);
    //
    // Initialisation de la mémoire partagée
    cdsm_shm_info_t* shm_info = cdsm_init(ctoken,ccidr,cport,sizeof(int));
    if (!shm_info) {
        return EXIT_FAILURE;
    }

    // Exemple d'utilisation : lire la valeur du compteur
    int* counter = (int*) shm_info->shm_ptr;
    *counter = 0; // Initialisation

    // Laisser le thread s'exécuter pendant un moment
    getchar();

    (*counter)++;

    getchar();

    printf("[counter=%d]\n",*counter);

    getchar();

    printf("[avant cdsm_cleanup]\n");
    // Nettoyage
    cdsm_cleanup(shm_info);

    printf("[apres cdsm_cleanup]\n");
    return EXIT_SUCCESS;
}


