#ifndef CDSM_PROTO_H
#define CDSM_PROTO_H
#include <stdint.h>
#include <stddef.h>

/* Dépendances explicites : ce header utilise CDSM_NONCE_WIRE_SIZE,
 * CDSM_AES_TAG_SIZE et CDSM_MAX_PLAIN_SIZE (cdsm_crypto.h) ainsi que
 * CDSM_IID_SIZE (cdsm_peers.h). Sans ces includes il ne compilait que grâce
 * à l'ordre d'inclusion choisi par les .c. */
#include "cdsm_crypto.h"
#include "cdsm_peers.h"

/* Version du protocole de transport (header de frame + handshake).
 *
 * 2 : ajout de l'identité d'instance (iid) au handshake de découverte.
 *     Un noeud qui redémarre conserve son IP mais présente une nouvelle iid ;
 *     sans elle, un redémarrage survenant entre deux scans réseau (downtime
 *     < intervalle de scan) est invisible : le pair redémarré n'est jamais
 *     ré-enfilé dans pending_init et reste bloqué dans cdsm_init() indéfiniment.
 *     Deux noeuds de versions différentes se rejettent (repli planned et
 *     documenté : monter tous les noeuds du cluster d'un coup).
 * 3 : dérivation clé/IV passée à HKDF-SHA256 à deux labels (D-12) : l'ancien
 *     schéma faisait IV = préfixe de la clé. Le fil changeant de bout en bout,
 *     un cluster mixé v2/v3 ne peut plus se déchiffrer — le rejet se fait au
 *     handshake (log explicite), pas silencieusement. Montée coordonnée.
 * 4 : le token n'est plus jamais utilisé comme matériau de vérification :
 *     tout (preuve handshake, clé/IV, HMAC jeton, noms de logs) derive d'un
 *     secret etire (PBKDF2-HMAC-SHA256 en v4-v6, Argon2id depuis v7 ; token,
 *     sel=CIDR normalise+port) calcule une fois au cdsm_init (D-13). En v3, le
 *     handshake repondait a n'importe quel nonce par SHA256(nonce||token) :
 *     oracle de brute-force hors-ligne pour un mot de passe humain. Depuis
 *     v4 la reponse est SHA256(nonce||secret etire) (cf.
 *     cdsm_hash_nonce_secret). Cluster mixe v3/v4 : rejet handshake.
 * 5 : le header crypto (epoch, orig_size) est authentifié par GCM en AAD
 *     (R-25). Sans AAD, un attaquant pouvait modifier l'epoch ou la taille
 *     annoncée pour provoquer des rejets, sans forger le contenu. Cluster
 *     mixe v4/v5 : rejet handshake.
 * 6 : arbre de clés (séparation de domaine) et handshake ECDHE-PSK (D-13).
 *     Chaque usage (preuve handshake, HMAC jeton, noms de logs/segment) a sa
 *     sous-clé HKDF. Le handshake échange des clés X25519 éphémères et
 *     s'authentifie par des tags HMAC sur tout le transcript : le serveur ne
 *     répond plus à un client qui ne prouve pas la PSK, et chaque paire de
 *     nœuds dérive une clé de session éphémère. Cluster mixe v5/v6 : rejet
 *     handshake (le serveur lit la version avant tout le reste).
 * 7 : etirement du token par Argon2id (m=64 MiB, t=3, p=1) au lieu de
 *     PBKDF2, et sel de KDF passe a "cdsm-kdf-salt:v2". Toutes les cles
 *     derivees changent : bump obligatoire, cluster mixte rejete.
 * 8 : payload interne des snapshots (cf. cdsm_delta.h) : le plaintext
 *     decompresse commence par un octet de type (0 = plein suivi de la SHM,
 *     1 = delta : base_epoch, base_crc32, patches offset/len/valeurs). Le
 *     header externe et l'AAD sont inchanges (orig_size reste la taille SHM) ;
 *     la capacite de decompression passe a orig_size+1. Les diffs ne
 *     s'appliquent qu'en mode SHM simple (pas de hook de merge). Cluster
 *     mixe v7/v8 : rejet handshake.
 * 9 : fragmentation au-dessus de CDSM_FRAG_CHUNK_SIZE (64 Kio) : le payload
 *     interne est decoupe en fragments de type 2 ([kind][index][total]
 *     [total_len][offset][chunk]), chacun compresse et chiffre dans sa propre
 *     trame (nonce/clé de session distincts, meme epoch/orig_size/AAD) ;
 *     reassemblage par pair cote recepteur (abandon si epoch change ou TTL
 *     30 s). En dessous du seuil, une seule trame (format v8 inchange).
 *     Cluster mixe v8/v9 : rejet handshake. */
#define CDSM_PROTO_VERSION 9

/* 'CDSM' */
#define CDSM_PROTO_MAGIC 0x4344534d

/* ================================================================
 * Borne de taille d'une trame de transport
 * ================================================================
 * Une trame légitime = header crypto (epoch 8 + orig 4 + cipher 4 + nonce 16)
 * + corps compressé (pire cas zlib : compressBound) + tag GCM.
 *
 * L'ancienne borne de 64 Mio dans cdsm_recv_block() contredisait
 * CDSM_MAX_PLAIN_SIZE (256 Mio) : une SHM incompressible au-delà de ~64 Mio
 * était rejetée à la réception alors que l'émetteur, lui, la compressait et
 * la chiffrait sans erreur. La borne est désormais dérivée du pire cas
 * réellement émissible.
 *
 * Garde : si CDSM_MAX_PLAIN_SIZE change, cette expression suit. Le test
 * tests/unit/test_protocol.c vérifie que la borne couvre l'ancien plafond.
 */
#define CDSM_CRYPTO_HEADER_SIZE 32u
#define CDSM_ZLIB_BOUND(n) \
    ((uint64_t)(n) + ((uint64_t)(n) >> 12) + ((uint64_t)(n) >> 14) + \
     ((uint64_t)(n) >> 25) + 13u)
#define CDSM_MAX_FRAME_SIZE \
    (CDSM_ZLIB_BOUND(CDSM_MAX_PLAIN_SIZE) + CDSM_AES_TAG_SIZE + CDSM_CRYPTO_HEADER_SIZE)

/* ================================================================
 * R-11 : encodage explicite little-endian du header crypto
 * ================================================================
 * Le format est documenté LE, mais le code copiait les entiers natifs
 * (`memcpy(&epoch, ...)`), donc big-endian. Ces helpers figent le fil :
 * un nœud BE et un nœud LE lisent désormais le même header. Le PAYLOAD SHM
 * reste, lui, dans la disposition mémoire de l'application : les nœuds d'un
 * cluster doivent toujours partager endianness et layout (documenté). */
static inline void cdsm_put_le32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xFFu);
    p[1] = (unsigned char)((v >> 8) & 0xFFu);
    p[2] = (unsigned char)((v >> 16) & 0xFFu);
    p[3] = (unsigned char)((v >> 24) & 0xFFu);
}
static inline uint32_t cdsm_get_le32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline void cdsm_put_le64(unsigned char *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (unsigned char)((v >> (8 * i)) & 0xFFu);
}
static inline uint64_t cdsm_get_le64(const unsigned char *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | (uint64_t)p[i];
    return v;
}

/* R-25 : AAD GCM du header crypto. On authentifie l'epoch et la taille
   annoncée : les modifier invalide le tag. Le champ cipher_size est déjà
   couvert implicitement par la longueur du texte chiffré et le contrôle
   structurel à la réception. */
#define CDSM_AAD_SIZE (8u + 4u)
static inline void cdsm_build_aad(unsigned char aad[CDSM_AAD_SIZE],
                                  uint64_t epoch, uint32_t orig_size) {
    cdsm_put_le64(aad, epoch);
    cdsm_put_le32(aad + 8, orig_size);
}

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

/* --- Handshake de découverte (port+1) --------------------------------------
 *
 * Proto v6 : ECDHE-PSK authentifié, 1 aller-retour.
 *
 * client -> serveur : [u32 proto_version][32 eph_c][16 nonce_c][16 iid_c][32 tag_c]  100 o
 * serveur -> client : [32 eph_s][16 iid_s][32 tag_s]                                  80 o
 *
 *   tag_c = HMAC-SHA256(K_hs, "cdsm-hs-c6" ‖ LE32(version) ‖ eph_c ‖ nonce_c ‖ iid_c)
 *   T     = "cdsm-hs-s6" ‖ LE32(version) ‖ eph_c ‖ nonce_c ‖ iid_c ‖ tag_c ‖ eph_s ‖ iid_s
 *   tag_s = HMAC-SHA256(K_hs, T)
 *
 * Le serveur VÉRIFIE tag_c avant de répondre : un client qui ne connaît pas la
 * PSK n'obtient aucune réponse (l'oracle handshake disparaît pour les
 * non-membres). Les deux côtés dérivent ensuite :
 *
 *   ss      = X25519(eph_priv, eph_pair)
 *   session = HKDF-SHA256(salt=nonce_c, IKM=ss,
 *                         info="cdsm-session-v6" ‖ iid_c ‖ iid_s)
 *
 * Les clés éphémères sont détruites après dérivation : la compromission
 * ultérieure du token ne déchiffre pas les sessions passées.
 *
 * Depuis v4, la preuve ne porte pas sur le token brut mais sur le secret
 * étiré (PBKDF2 en v4-v6, Argon2id en v7) ; depuis v6, elle porte sur une
 * sous-clé (K_hs) et non sur le secret lui-même. */
#define CDSM_HS_CLIENT_SEND_SIZE (4 + 32 + CDSM_NONCE_WIRE_SIZE + CDSM_IID_SIZE + 32)
#define CDSM_HS_SERVER_SEND_SIZE (32 + CDSM_IID_SIZE + 32)

/* Encode et envoie un bloc (header + payload) sur un socket connecté */
int cdsm_send_block(int sockfd, const void *data, size_t len);
/* Reçoit un bloc complet (alloue *out via malloc) en refusant tout payload
   supérieur à CDSM_MAX_FRAME_SIZE. Retourne longueur ou -1. */
ssize_t cdsm_recv_block(int sockfd, void **out_data);
/* Variante à borne explicite (utilisée par les tests : permet d'exercer le
   rejet d'une trame trop grande sans allouer 256 Mio). Retourne longueur ou
   -1 ; errno = EINVAL si payload_len vaut 0 ou dépasse max_len. */
ssize_t cdsm_recv_block_max(int sockfd, void **out_data, size_t max_len);

#endif /* CDSM_PROTO_H */