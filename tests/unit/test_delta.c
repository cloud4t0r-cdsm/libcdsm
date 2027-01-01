/* test_delta.c — proto v8 : payload interne plein / delta (cdsm_delta.c).
 *
 * Oracles :
 *  - tous les octets changés ou données identiques -> plein (kind=0) ;
 *  - petite mutation -> delta strictement plus petit, appliqué = état cible ;
 *  - mutations multiples non contiguës -> patchs distincts, application OK ;
 *  - encode(delta) puis parse base_epoch/base_crc, apply revalide ;
 *  - rejets : kind inconnu, full de mauvaise longueur, delta tronqué,
 *    dépassement offset+len, nb patchs > shm_size, patch de longueur nulle,
 *    octets en trop, buffers NULL ;
 *  - delta plus gros qu'un plein -> repli plein automatique.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cdsm_delta.h"
#include "cdsm_proto.h"

static int fails = 0;
static void check(int cond, const char *label) {
    if (!cond) { printf("FAIL %s\n", label); fails++; }
}

int main(void) {
    enum { N = 256 };
    unsigned char a[N], b[N], out[N];
    for (int i = 0; i < N; i++) a[i] = (unsigned char)(i * 3 + 1);

    size_t len = 0;
    int used = -1;

    /* Plein : pas de base. */
    unsigned char *p = cdsm_payload_encode(a, N, NULL, 0, 0, 0, &len, &used);
    check(p != NULL && used == 0 && len == N + 1, "encode plein sans base");
    check(cdsm_payload_kind(p, len) == CDSM_PAYLOAD_FULL, "kind plein");
    check(cdsm_payload_full_ok(p, len, N), "full_ok vrai");
    check(!cdsm_payload_full_ok(p, len - 1, N), "full_ok rejette taille");
    check(!cdsm_payload_full_ok(p, len, N + 1), "full_ok rejette shm_size");
    check(cdsm_payload_delta_parse(p, len, N, NULL, NULL) != 0, "parse delta rejette un plein");
    free(p);

    /* Base identique : delta 0 patch (encore strictement plus petit). */
    memcpy(b, a, N);
    p = cdsm_payload_encode(b, N, a, N, 77, 0x12345678u, &len, &used);
    check(p != NULL && used == 1 && len == CDSM_DELTA_HEADER_SIZE, "delta vide");
    uint64_t be = 0; uint32_t bc = 0;
    check(cdsm_payload_delta_parse(p, len, N, &be, &bc) == 0, "parse delta vide");
    check(be == 77 && bc == 0x12345678u, "base epoch/crc extraits");
    memcpy(out, a, N);
    check(cdsm_payload_delta_apply(out, N, p, len) == 0 && memcmp(out, a, N) == 0,
          "apply delta vide");
    free(p);

    /* Mutation contiguë unique. */
    b[10] ^= 0xFF; b[11] ^= 0x0F; b[12] ^= 0xAA;
    p = cdsm_payload_encode(b, N, a, N, 5, 0xCAFEBABEu, &len, &used);
    check(p != NULL && used == 1 && len < N + 1, "delta plus petit que plein");
    check(cdsm_payload_delta_parse(p, len, N, &be, &bc) == 0 && be == 5 && bc == 0xCAFEBABEu,
          "parse delta simple");
    memcpy(out, a, N);
    check(cdsm_payload_delta_apply(out, N, p, len) == 0 && memcmp(out, b, N) == 0,
          "apply delta simple");

    /* Rejets structurels sur ce delta valide. */
    unsigned char bad[512];
    size_t blen = len;
    memcpy(bad, p, blen);
    bad[0] = 9;
    check(cdsm_payload_kind(bad, blen) == -1, "kind inconnu");
    check(cdsm_payload_delta_parse(bad, blen, N, NULL, NULL) != 0, "parse rejette kind inconnu");
    free(p);

    /* Troncatures. */
    b[10] ^= 0xFF; b[11] ^= 0x0F; b[12] ^= 0xAA;
    b[200] ^= 0x55; b[201] ^= 0x66;
    p = cdsm_payload_encode(b, N, a, N, 9, 0x11112222u, &len, &used);
    check(p != NULL && used == 1, "delta 2 patchs");
    memcpy(out, a, N);
    check(cdsm_payload_delta_apply(out, N, p, len) == 0 && memcmp(out, b, N) == 0,
          "apply 2 patchs");
    for (size_t cut = 1; cut < 20 && cut < len; cut++) {
        check(cdsm_payload_delta_parse(p, len - cut, N, NULL, NULL) != 0, "delta tronque rejete");
    }
    memcpy(bad, p, len);
    bad[len - 1] ^= 0xFF;
    check(cdsm_payload_delta_parse(bad, len, N, NULL, NULL) == 0, "octet altere reste structurellement valide");
    /* offset + len hors SHM : premier patch offset 10, on pousse offset a N-2 avec len 5. */
    memcpy(bad, p, len);
    cdsm_put_le32(bad + CDSM_DELTA_HEADER_SIZE, (uint32_t)(N - 2));
    cdsm_put_le32(bad + CDSM_DELTA_HEADER_SIZE + 4, 5u);
    check(cdsm_payload_delta_parse(bad, len, N, NULL, NULL) != 0, "patch hors SHM rejete");
    check(cdsm_payload_delta_apply(out, N, bad, len) != 0, "apply rejette patch hors SHM");
    /* patch len 0 */
    memcpy(bad, p, len);
    cdsm_put_le32(bad + CDSM_DELTA_HEADER_SIZE + 4, 0u);
    check(cdsm_payload_delta_parse(bad, len, N, NULL, NULL) != 0, "patch length 0 rejete");
    /* nb patchs > shm_size */
    memcpy(bad, p, len);
    cdsm_put_le32(bad + 13, (uint32_t)(N + 1));
    check(cdsm_payload_delta_parse(bad, len, N, NULL, NULL) != 0, "nb patchs > shm_size rejete");
    /* octet en trop */
    memcpy(bad, p, len);
    check(cdsm_payload_delta_parse(bad, len + 1, N, NULL, NULL) != 0, "octet en trop rejete");
    free(p);

    /* Delta plus gros qu'un plein (octets alternes modifies) -> plein. */
    for (int i = 0; i < N; i++) b[i] = (unsigned char)(a[i] ^ (i & 1));
    p = cdsm_payload_encode(b, N, a, N, 1, 2, &len, &used);
    check(p != NULL && used == 0 && len == N + 1, "repli plein si delta plus gros");
    free(p);

    /* Entrées invalides. */
    check(cdsm_payload_encode(NULL, N, NULL, 0, 0, 0, &len, &used) == NULL, "encode data NULL");
    check(cdsm_payload_encode(a, N, NULL, 0, 0, 0, NULL, &used) == NULL, "encode out_len NULL");
    check(cdsm_payload_encode(a, 0, NULL, 0, 0, 0, &len, &used) == NULL, "encode size 0");
    check(cdsm_payload_kind(NULL, 10) == -1, "kind NULL");
    check(cdsm_payload_kind(a, 0) == -1, "kind len 0");
    check(!cdsm_payload_full_ok(NULL, 10, N), "full_ok NULL");
    check(cdsm_payload_delta_apply(NULL, N, bad, len) != 0, "apply shm NULL");
    check(cdsm_payload_delta_parse(NULL, 0, N, NULL, NULL) != 0, "parse NULL");

    /* ---- Fragmentation (proto v9) ---- */
    check(cdsm_frag_total_for(0) == 0, "frag_total 0");
    check(cdsm_frag_total_for(1) == 1, "frag_total 1");
    check(cdsm_frag_total_for(CDSM_FRAG_CHUNK_SIZE) == 1, "frag_total seuil");
    check(cdsm_frag_total_for(CDSM_FRAG_CHUNK_SIZE + 1u) == 2, "frag_total seuil+1");
    check(cdsm_frag_total_for((size_t)CDSM_MAX_PLAIN_SIZE + 2u) == 0, "frag_total > max");

    size_t big_len = (size_t)CDSM_FRAG_CHUNK_SIZE * 2u + 123u;
    unsigned char *big = malloc(big_len);
    unsigned char *re = malloc(big_len);
    check(big && re, "alloc gros buffer");
    if (big && re) {
        for (size_t i = 0; i < big_len; i++) big[i] = (unsigned char)(i * 13 + 5);
        unsigned total = cdsm_frag_total_for(big_len);
        check(total == 3, "frag_total 3");
        for (unsigned i = 0; i < total; i++) {
            size_t fl = 0;
            unsigned char *f = cdsm_frag_build(big, big_len, i, &fl);
            check(f != NULL && cdsm_payload_kind(f, fl) == CDSM_PAYLOAD_FRAGMENT,
                  "frag_build kind");
            cdsm_frag_view_t v;
            check(f && cdsm_frag_parse(f, fl, big_len, &v) == 0, "frag_parse valide");
            check(v.index == i && v.total == total && v.total_len == big_len &&
                  v.offset == i * CDSM_FRAG_CHUNK_SIZE, "frag_parse champs");
            size_t want_chunk = (i + 1u == total) ? big_len - 2u * CDSM_FRAG_CHUNK_SIZE
                                                  : CDSM_FRAG_CHUNK_SIZE;
            check(v.chunk_len == want_chunk, "frag_parse taille chunk");
            if (f) memcpy(re + v.offset, v.chunk, v.chunk_len);
            if (i == 0 && f) {
                /* Rejets structurels sur le premier fragment. */
                unsigned char *m = malloc(fl);
                if (m) {
                    memcpy(m, f, fl);
                    m[0] = CDSM_PAYLOAD_FULL;
                    check(cdsm_frag_parse(m, fl, big_len, &v) != 0, "frag kind invalide");
                    memcpy(m, f, fl);
                    check(cdsm_frag_parse(m, fl - 1, big_len, &v) != 0, "frag tronque");
                    memcpy(m, f, fl);
                    cdsm_put_le32(m + 5, 4);
                    check(cdsm_frag_parse(m, fl, big_len, &v) != 0, "frag total incoherent");
                    memcpy(m, f, fl);
                    cdsm_put_le32(m + 1, total);
                    check(cdsm_frag_parse(m, fl, big_len, &v) != 0, "frag index hors bornes");
                    memcpy(m, f, fl);
                    cdsm_put_le32(m + 13, 7);
                    check(cdsm_frag_parse(m, fl, big_len, &v) != 0, "frag offset incoherent");
                    memcpy(m, f, fl);
                    cdsm_put_le32(m + 9, CDSM_FRAG_CHUNK_SIZE * 2u);
                    check(cdsm_frag_parse(m, fl, big_len, &v) != 0, "frag total_len incoherent");
                    memcpy(m, f, fl);
                    check(cdsm_frag_parse(m, fl, big_len - 1u, &v) != 0, "frag total_len > max_total");
                    check(cdsm_frag_parse(m, 5, big_len, &v) != 0, "frag trop court");
                    free(m);
                }
            }
            free(f);
        }
        check(memcmp(re, big, big_len) == 0, "reassemblage des 3 fragments");
        size_t dl = 0;
        check(cdsm_frag_build(big, big_len, total, &dl) == NULL, "frag_build index invalide");
        check(cdsm_frag_build(big, 100, 0, &dl) == NULL, "frag_build sous le seuil");
        check(cdsm_frag_build(NULL, big_len, 0, &dl) == NULL, "frag_build inner NULL");
        free(big);
        free(re);
    }
    {
        unsigned char small[32];
        memset(small, 0x33, sizeof(small));
        size_t cnt = 0;
        cdsm_comp_frag_t *cf = cdsm_prepare_fragments(small, sizeof(small), &cnt);
        check(cf != NULL && cnt == 1 && cf[0].data != NULL && cf[0].len > 0,
              "prepare_fragments trame unique");
        cdsm_free_fragments(cf, cnt);
        check(cdsm_prepare_fragments(NULL, 10, &cnt) == NULL, "prepare_fragments NULL");
        check(cdsm_prepare_fragments(small, 0, &cnt) == NULL, "prepare_fragments taille 0");
        cdsm_free_fragments(NULL, 0);
    }

    if (fails) { printf("test_delta : %d FAIL\n", fails); return 1; }
    printf("test_delta : PASS\n");
    return 0;
}
