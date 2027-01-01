/* cdsm_delta.c — encodage/décodage du payload interne plein/delta (proto v8).
 * Voir include/cdsm_delta.h pour le format et les invariants. */
#include <stdlib.h>
#include <string.h>
#include "cdsm_delta.h"
#include "cdsm_proto.h"
#include "cdsm_common.h"

unsigned char *cdsm_payload_encode(const unsigned char *data, size_t size,
                                   const unsigned char *base, size_t base_size,
                                   uint64_t base_epoch, uint32_t base_crc,
                                   size_t *out_len, int *used_delta) {
    if (!data || !out_len || size == 0) return NULL;
    if (used_delta) *used_delta = 0;
    if (size > UINT32_MAX) return NULL; /* offsets/tailles de patch en u32 */

    /* 1) Mesure du delta : runs contigus d'octets modifiés. On abandonne dès
       que l'encodage dépasse la taille d'un plein (size + 1). */
    if (base && base_size == size) {
        size_t n_patch = 0;
        size_t encoded = CDSM_DELTA_HEADER_SIZE;
        for (size_t i = 0; i < size;) {
            if (data[i] == base[i]) { i++; continue; }
            size_t start = i;
            while (i < size && data[i] != base[i]) i++;
            n_patch++;
            encoded += 8u + (i - start);
            if (encoded >= size + 1u) break;
        }
        if (encoded < size + 1u && n_patch <= UINT32_MAX) {
            unsigned char *out = malloc(encoded);
            if (!out) return NULL;
            out[0] = CDSM_PAYLOAD_DELTA;
            cdsm_put_le64(out + 1, base_epoch);
            cdsm_put_le32(out + 9, base_crc);
            cdsm_put_le32(out + 13, (uint32_t)n_patch);
            size_t w = CDSM_DELTA_HEADER_SIZE;
            for (size_t i = 0; i < size;) {
                if (data[i] == base[i]) { i++; continue; }
                size_t start = i;
                while (i < size && data[i] != base[i]) i++;
                size_t run = i - start;
                cdsm_put_le32(out + w, (uint32_t)start); w += 4;
                cdsm_put_le32(out + w, (uint32_t)run); w += 4;
                memcpy(out + w, data + start, run); w += run;
            }
            *out_len = w;
            if (used_delta) *used_delta = 1;
            return out;
        }
    }

    /* 2) Plein : kind=0 suivi des size octets de la SHM. */
    unsigned char *out = malloc(size + 1u);
    if (!out) return NULL;
    out[0] = CDSM_PAYLOAD_FULL;
    memcpy(out + 1, data, size);
    *out_len = size + 1u;
    return out;
}

int cdsm_payload_kind(const unsigned char *payload, size_t len) {
    if (!payload || len == 0) return -1;
    if (payload[0] == CDSM_PAYLOAD_FULL) return (int)CDSM_PAYLOAD_FULL;
    if (payload[0] == CDSM_PAYLOAD_DELTA) return (int)CDSM_PAYLOAD_DELTA;
    if (payload[0] == CDSM_PAYLOAD_FRAGMENT) return (int)CDSM_PAYLOAD_FRAGMENT;
    return -1;
}

int cdsm_payload_full_ok(const unsigned char *payload, size_t len, size_t shm_size) {
    if (!payload || shm_size == 0) return 0;
    if (shm_size > SIZE_MAX - 1u) return 0;
    return len == shm_size + 1u && payload[0] == CDSM_PAYLOAD_FULL;
}

static int delta_walk(const unsigned char *payload, size_t len, size_t shm_size,
                      uint64_t *base_epoch, uint32_t *base_crc, uint32_t *n_out) {
    if (!payload || !shm_size || len < CDSM_DELTA_HEADER_SIZE ||
        payload[0] != CDSM_PAYLOAD_DELTA) return -1;
    uint64_t be = cdsm_get_le64(payload + 1);
    uint32_t bc = cdsm_get_le32(payload + 9);
    uint32_t n = cdsm_get_le32(payload + 13);
    /* Chaque patch porte au moins 1 octet : n > shm_size est invalide. */
    if ((uint64_t)n > (uint64_t)shm_size) return -1;
    size_t pos = CDSM_DELTA_HEADER_SIZE;
    for (uint32_t k = 0; k < n; k++) {
        if (len - pos < 8u) return -1;
        uint32_t off = cdsm_get_le32(payload + pos);
        uint32_t plen = cdsm_get_le32(payload + pos + 4);
        pos += 8u;
        if (plen == 0) return -1;
        if ((uint64_t)off + (uint64_t)plen > (uint64_t)shm_size) return -1;
        if (len - pos < (size_t)plen) return -1;
        pos += (size_t)plen;
    }
    if (pos != len) return -1;
    if (base_epoch) *base_epoch = be;
    if (base_crc) *base_crc = bc;
    if (n_out) *n_out = n;
    return 0;
}

int cdsm_payload_delta_parse(const unsigned char *payload, size_t len, size_t shm_size,
                             uint64_t *base_epoch, uint32_t *base_crc) {
    return delta_walk(payload, len, shm_size, base_epoch, base_crc, NULL);
}

int cdsm_payload_delta_apply(unsigned char *shm, size_t shm_size,
                             const unsigned char *payload, size_t len) {
    if (!shm) return -1;
    uint32_t n = 0;
    if (delta_walk(payload, len, shm_size, NULL, NULL, &n) != 0) return -1;
    size_t pos = CDSM_DELTA_HEADER_SIZE;
    for (uint32_t k = 0; k < n; k++) {
        uint32_t off = cdsm_get_le32(payload + pos);
        uint32_t plen = cdsm_get_le32(payload + pos + 4);
        pos += 8u;
        memcpy(shm + off, payload + pos, plen);
        pos += plen;
    }
    return 0;
}

/* ============================ Fragmentation (proto v9) ==================== */

unsigned cdsm_frag_total_for(size_t total_len) {
    if (total_len == 0 || total_len > (size_t)CDSM_MAX_PLAIN_SIZE + 1u) return 0;
    if (total_len <= (size_t)CDSM_FRAG_CHUNK_SIZE) return 1;
    return (unsigned)((total_len + CDSM_FRAG_CHUNK_SIZE - 1u) / CDSM_FRAG_CHUNK_SIZE);
}

unsigned char *cdsm_frag_build(const unsigned char *inner, size_t inner_len,
                               unsigned frag_index, size_t *out_len) {
    if (!inner || !out_len) return NULL;
    unsigned total = cdsm_frag_total_for(inner_len);
    if (total < 2 || frag_index >= total) return NULL;
    size_t offset = (size_t)frag_index * (size_t)CDSM_FRAG_CHUNK_SIZE;
    size_t chunk = inner_len - offset;
    if (chunk > (size_t)CDSM_FRAG_CHUNK_SIZE) chunk = (size_t)CDSM_FRAG_CHUNK_SIZE;
    if (chunk == 0) return NULL;
    size_t len = (size_t)CDSM_FRAG_HEADER_SIZE + chunk;
    unsigned char *out = malloc(len);
    if (!out) return NULL;
    out[0] = CDSM_PAYLOAD_FRAGMENT;
    cdsm_put_le32(out + 1, (uint32_t)frag_index);
    cdsm_put_le32(out + 5, (uint32_t)total);
    cdsm_put_le32(out + 9, (uint32_t)inner_len);
    cdsm_put_le32(out + 13, (uint32_t)offset);
    memcpy(out + CDSM_FRAG_HEADER_SIZE, inner + offset, chunk);
    *out_len = len;
    return out;
}

int cdsm_frag_parse(const unsigned char *payload, size_t len, size_t max_total,
                    cdsm_frag_view_t *out) {
    if (!payload || !out || len < (size_t)CDSM_FRAG_HEADER_SIZE + 1u ||
        payload[0] != CDSM_PAYLOAD_FRAGMENT) return -1;
    uint32_t index = cdsm_get_le32(payload + 1);
    uint32_t total = cdsm_get_le32(payload + 5);
    uint32_t total_len = cdsm_get_le32(payload + 9);
    uint32_t offset = cdsm_get_le32(payload + 13);
    if (total_len == 0 || (size_t)total_len > max_total) return -1;
    unsigned expected_total = cdsm_frag_total_for((size_t)total_len);
    if (expected_total < 2 || total != expected_total) return -1;
    if (index >= total) return -1;
    uint64_t expected_off = (uint64_t)index * (uint64_t)CDSM_FRAG_CHUNK_SIZE;
    if ((uint64_t)offset != expected_off || expected_off >= (uint64_t)total_len)
        return -1;
    size_t expected_chunk = (index + 1u == total)
        ? (size_t)total_len - (size_t)offset
        : (size_t)CDSM_FRAG_CHUNK_SIZE;
    if (expected_chunk == 0 || expected_chunk > (size_t)CDSM_FRAG_CHUNK_SIZE)
        return -1;
    size_t chunk = len - (size_t)CDSM_FRAG_HEADER_SIZE;
    if (chunk != expected_chunk) return -1;
    out->index = index;
    out->total = total;
    out->total_len = total_len;
    out->offset = offset;
    out->chunk = payload + CDSM_FRAG_HEADER_SIZE;
    out->chunk_len = chunk;
    return 0;
}

cdsm_comp_frag_t *cdsm_prepare_fragments(const unsigned char *inner, size_t inner_len,
                                         size_t *out_count) {
    if (!inner || !out_count) return NULL;
    unsigned total = cdsm_frag_total_for(inner_len);
    if (total == 0) return NULL;
    cdsm_comp_frag_t *frags = calloc(total, sizeof(*frags));
    if (!frags) return NULL;
    for (unsigned i = 0; i < total; i++) {
        unsigned char *plain = NULL;
        size_t plain_len = 0;
        const unsigned char *src = inner;
        size_t src_len = inner_len;
        if (total > 1) {
            plain = cdsm_frag_build(inner, inner_len, i, &plain_len);
            if (!plain) { cdsm_free_fragments(frags, total); return NULL; }
            src = plain;
            src_len = plain_len;
        }
        frags[i].data = cdsm_compress(src, src_len, &frags[i].len);
        free(plain);
        if (!frags[i].data) { cdsm_free_fragments(frags, total); return NULL; }
    }
    *out_count = total;
    return frags;
}

void cdsm_free_fragments(cdsm_comp_frag_t *frags, size_t count) {
    if (!frags) return;
    for (size_t i = 0; i < count; i++) free(frags[i].data);
    free(frags);
}
