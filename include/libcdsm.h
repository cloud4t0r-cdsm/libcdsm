#include <semaphore.h>
#include <cdsm_shm.h>

/* defines */

/* funcs prototypes */
extern cdsm_shm_info_t* cdsm_init(const char * ,const char * ,int ,size_t );
extern void cdsm_cleanup(cdsm_shm_info_t*);
