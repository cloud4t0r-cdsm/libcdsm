/* cdsm_send.h — envoi d'une trame snapshot déjà compressée vers un pair
 * (partagé entre refresh_dsm.c et jetons.c). */
#ifndef CDSM_SEND_H
#define CDSM_SEND_H

#include <stddef.h>
#include <stdint.h>

#define CDSM_SEND_OK          0
#define CDSM_SEND_ERR_CONNECT 1
#define CDSM_SEND_ERR_OTHER   2

/* Chiffre `comp` avec la clé de session (nonce aléatoire, AAD epoch|shm_size),
 * ouvre une connexion vers ip:port, envoie une trame cdsm_send_block et
 * referme. Retourne CDSM_SEND_OK, ERR_CONNECT ou ERR_OTHER. */
int cdsm_send_compressed_frame(const char *ip, const unsigned char session[32],
                               const unsigned char *comp, size_t comp_len,
                               uint64_t epoch, size_t shm_size);

#endif /* CDSM_SEND_H */
