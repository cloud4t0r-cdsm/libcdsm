#ifndef CDSM_PROTO_H
#define CDSM_PROTO_H
#include <stdint.h>
#include <stddef.h>

#define CDSM_PROTO_MAGIC 0x4344534d  /* 'CDSM' */
#define CDSM_PROTO_VERSION 1

/* Type de message futur (pour extension) */
typedef enum {
    CDSM_MSG_SHM_BLOCK = 1
} cdsm_msg_type_t;

#pragma pack(push,1)
typedef struct {
    uint32_t magic;      /* CDSM_PROTO_MAGIC */
    uint16_t version;    /* CDSM_PROTO_VERSION */
    uint16_t type;       /* cdsm_msg_type_t */
    uint32_t payload_len;/* longueur des données */
    uint32_t crc32;      /* CRC32 des données brutes */
} cdsm_msg_header_t;
#pragma pack(pop)

/* Encode et envoie un bloc (header + payload) sur un socket connecté */
int cdsm_send_block(int sockfd, const void *data, size_t len);
/* Reçoit un bloc complet (alloue *out via malloc). Retourne longueur ou -1 */
ssize_t cdsm_recv_block(int sockfd, void **out_data);

#endif /* CDSM_PROTO_H */
