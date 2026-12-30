/* cdsm_delta.h — format interne des snapshots (proto v8) : plein ou delta.
 *
 * Le plaintext décompressé d'un snapshot (après déchiffrement AES-256-GCM)
 * commence par un octet de type :
 *   0 (CDSM_PAYLOAD_FULL)  : [u8 kind][shm_size octets de la SHM]
 *   1 (CDSM_PAYLOAD_DELTA) : [u8 kind][u64 base_epoch][u32 base_crc32]
 *                            [u32 nb_patchs] puis nb_patchs ×
 *                            {[u32 offset][u32 len][len octets]}
 * Entiers little-endian.
 *
 * Le header externe (epoch, orig_size, cipher_size, nonce) et l'AAD GCM ne
 * changent pas : orig_size reste la taille de la SHM (contrôle D-14), AAD =
 * epoch|orig_size. La capacité de décompression est orig_size + 1 (pire cas :
 * payload plein complet).
 *
 * Un delta ne s'applique que si le CRC32 de la SHM locale courante égale
 * base_crc32 (et en mode SHM simple, sans hook de merge). Sinon la trame est
 * rejetée : l'émetteur renvoie un snapshot plein au plus tard après
 * CDSM_DELTA_MAX_STREAK deltas consécutifs ou dès qu'un envoi échoue.
 */
#ifndef CDSM_DELTA_H
#define CDSM_DELTA_H

#include <stddef.h>
#include <stdint.h>

#define CDSM_PAYLOAD_FULL  0u
#define CDSM_PAYLOAD_DELTA 1u
#define CDSM_DELTA_HEADER_SIZE (1u + 8u + 4u + 4u)

/* Plafond de deltas consécutifs avant de renvoyer un snapshot plein
   (rattrape un pair qui a redémarré et refuse silencieusement les deltas). */
#define CDSM_DELTA_MAX_STREAK 8u

/* Construit le payload interne à partir de `data` (taille `size`).
   Si `base` (même taille, `base_size == size`) permet un delta strictement
   plus petit que le plein (size + 1 octets), encode un delta et met
   *used_delta = 1 ; sinon encode un plein et met *used_delta = 0.
   Retourne un buffer malloc (longueur *out_len) ou NULL si data/out_len NULL,
   size == 0 ou allocation impossible. */
unsigned char *cdsm_payload_encode(const unsigned char *data, size_t size,
                                   const unsigned char *base, size_t base_size,
                                   uint64_t base_epoch, uint32_t base_crc,
                                   size_t *out_len, int *used_delta);

/* Retourne CDSM_PAYLOAD_FULL, CDSM_PAYLOAD_DELTA, ou -1 si vide/inconnu. */
int cdsm_payload_kind(const unsigned char *payload, size_t len);

/* Vrai ssi `payload` est un plein valide pour une SHM de `shm_size` octets. */
int cdsm_payload_full_ok(const unsigned char *payload, size_t len, size_t shm_size);

/* Valide la structure complète d'un delta (bornes de chaque patch dans la
   SHM, pas de dépassement, consommation exacte du buffer) et extrait
   base_epoch/base_crc. Retourne 0 si valide, -1 sinon. */
int cdsm_payload_delta_parse(const unsigned char *payload, size_t len, size_t shm_size,
                             uint64_t *base_epoch, uint32_t *base_crc);

/* Applique un delta précédemment validé à `shm` (taille `shm_size`).
   Revalide la structure avant toute copie. Retourne 0 si appliqué, -1 sinon. */
int cdsm_payload_delta_apply(unsigned char *shm, size_t shm_size,
                             const unsigned char *payload, size_t len);

#endif /* CDSM_DELTA_H */
