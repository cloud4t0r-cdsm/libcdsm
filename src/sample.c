#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
    struct memvars {
	    int count;
	    char text[256];
    };
    typedef struct memvars *SHARED;
    SHARED mem;

    cdsm_shm_info_t* shm_info = cdsm_init(ctoken,ccidr,cport,sizeof(struct memvars));
    if (!shm_info) {
        return EXIT_FAILURE;
    }

    // Exemple d'utilisation : lire la valeur du compteur
    /*int* counter = (int*) shm_info->shm_ptr; */
    mem=(SHARED)shm_info->shm_ptr; 

while (1) {
    int c = 0;
    if (cdsm_shm_lock(shm_info) != 0) break;
    c = mem->count;
    cdsm_shm_unlock(shm_info);
    if (c >= 10) break;

    // Laisser le thread s'exécuter pendant un moment
    getchar();

    /* R-23 : toute écriture concurrente avec les threads internes passe par
       le verrou du segment (cdsm_shm_lock), comme le recommandent le README
       et cdsm_test_shared.h. */
    if (cdsm_shm_lock(shm_info) == 0) {
        mem->count++;
        snprintf(mem->text,sizeof(mem->text),"test cloud4t0r ");
        mem->text[14]=(char)(mem->count + 31);
        cdsm_shm_unlock(shm_info);
    }

    getchar();

    if (cdsm_shm_lock(shm_info) == 0) {
        c = mem->count;
        char text[256];
        snprintf(text, sizeof(text), "%s", mem->text);
        cdsm_shm_unlock(shm_info);
        printf("[counter=%d]\n",c);
        printf("[text=%s]\n",text);
    }
}
    /*getchar();*/

    printf("[avant cdsm_cleanup]\n");
    // Nettoyage
    cdsm_cleanup(shm_info);

    printf("[apres cdsm_cleanup]\n");
    return EXIT_SUCCESS;
}


