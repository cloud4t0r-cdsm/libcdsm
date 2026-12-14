#ifndef CDSM_CRYPTO_H
#define CDSM_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* Constantes GCM (AES-256-GCM) */
#define CDSM_AES_GCM_IV_SIZE 12
#define CDSM_AES_TAG_SIZE 16
#define CDSM_NONCE_WIRE_SIZE 16 /* nonce aléatoire transmis dans le header inline */
#define CDSM_MAX_PLAIN_SIZE  (256ULL * 1024 * 1024) /* borne max données (dé)chiffrées / (dé)compressées */

/* Calcule SHA256(nonce ‖ secret) dans out (32 octets). Retourne 0 si OK, -1 sinon.
   D-13 : le materiau n'est plus le token brut mais le secret etire (32 o). */
int cdsm_hash_nonce_secret(const unsigned char *nonce, size_t nonce_len,
                           const unsigned char *secret, size_t secret_len, unsigned char out[32]);

/* Génère un nonce aléatoire de 16 octets. Retourne 0 si OK, -1 sinon. */
int cdsm_generate_nonce(unsigned char nonce[CDSM_NONCE_WIRE_SIZE]);

/* Génère un entier 64 bits aléatoire non nul (pour epoch initiale, etc.).
   Retourne 0 si OK, -1 sinon. */
int cdsm_generate_random_u64(uint64_t *out);

/* ================================================================
 * D-13 : étirement du token en secret de cluster.
 *
 * Le token est le matériau racine du cluster (handshake, clé/IV, HMAC
 * jeton, noms de logs). Vérifié par des primitives rapides, c'est une
 * oracle de brute-force hors-ligne pour quiconque capture un échantillon.
 * cdsm_stretch_secret applique Argon2id depuis v7 (PBKDF2-HMAC-SHA256
 * jusqu'à v6) avec un sel dérivé du CIDR normalisé + port : identique sur
 * tous les nœuds, propre à chaque cluster. Appelé UNE fois au cdsm_init —
 * coût unique au démarrage, zéro par handshake (le scan sonde chaque IP du
 * CIDR, un KDF lent par handshake casserait la découverte).
 * ================================================================ */
#define CDSM_SECRET_SIZE 32

/* Proto v7 (D-13) : etirement du token par Argon2id (OpenSSL >= 3.2,
   provider par defaut). Parametres choisis pour un cout ~0,1-0,2 s au
   demarrage, une seule fois par processus :
     m = 64 MiB, t = 3 passes, p = 1 lane, threads = 1.
   Argon2id combine resistance GPU/ASIC (memoire) et cote canal auxiliaire. */
#define CDSM_ARGON2_MEM_KIB 65536u   /* 64 MiB */
#define CDSM_ARGON2_ITER    3u
#define CDSM_ARGON2_LANES   1u

/* Etire token+cidr+port dans out (32 o). Retourne 0 si OK, -1 sinon
   (CIDR invalide, Argon2id en échec). */
int cdsm_stretch_secret(const char *tok, const char *net_cidr, int port,
                        unsigned char out[CDSM_SECRET_SIZE]);

/* Normalise un CIDR "a.b.c.d/p" en "reseau/p" (bits hôte masqués) :
   "10.0.0.1/24" et "10.0.0.0/24" donnent le même sel. */
int cdsm_normalize_cidr(const char *net_cidr, char out[], size_t outlen);

/* R-13 : parse un préfixe CIDR strict (entier décimal nu dans [0,32]).
   Retourne 0 si OK, -1 sinon. */
int cdsm_parse_prefix(const char *s, int *out);

/* D-13/E : heuristique d'entropie. Non nul si le token ressemble à un
   mot de passe humain (court ou peu de classes de caractères). */
int cdsm_token_is_weak(const char *tok);

/* R-12 : empreinte hexadécimale (64 caractères + NUL) du secret étiré,
   pour nommer le segment SHM sans exposer le token. Doit être appelée
   après cdsm_stretch_secret(). */
int cdsm_secret_fingerprint(char out[65]);

#define CDSM_TOKEN_TAG_SIZE 16

/* Calcule HMAC-SHA256(clé=secret binaire, msg) tronqué à 16 octets.
   Retourne 0 si OK, -1 sinon. */
int cdsm_hmac_tag(const unsigned char *msg, size_t msg_len,
                  const unsigned char *key, size_t key_len, unsigned char out_tag[CDSM_TOKEN_TAG_SIZE]);

/* ================================================================
 * Proto v6 (D-13) — arbre de clés et forward secrecy
 * ================================================================
 * Le secret étiré n'est plus utilisé directement : trois sous-clés
 * indépendantes en sont dérivées une fois au cdsm_init, une par usage.
 * Chaque clé porte sa propre séparation de domaine (HKDF, labels fixes) :
 * une preuve de handshake ne peut plus servir de nom de fichier, etc.
 * ================================================================ */
typedef struct {
    unsigned char hs[32];    /* preuve de session handshake (tags ECDHE-PSK) */
    unsigned char token[32]; /* HMAC du canal jeton (port+2)                 */
    unsigned char name[32];  /* noms de logs et de segment SHM               */
} cdsm_keys_t;

/* Remplit les trois sous-clés depuis le secret étiré. Retourne 0 si OK. */
int cdsm_derive_subkeys(const unsigned char *secret, size_t secret_len, cdsm_keys_t *out);

/* Nom hexadécimal (64 caractères + NUL) = HMAC-SHA256(cdsm_keys.name, label),
   label = "log" ou "shm". Stable entre redémarrages (même cluster). */
int cdsm_name_fingerprint(const char *label, char out[65]);

/* --- X25519 (OpenSSL >= 1.1.1) ---------------------------------- */
/* Génère une paire éphémère. priv/pub : 32 octets. */
int cdsm_x25519_keypair(unsigned char priv[32], unsigned char pub[32]);
/* Calcule le secret partagé ; refuse le point tout-à-zéro (ordre faible). */
int cdsm_x25519_shared(const unsigned char priv[32], const unsigned char peer_pub[32],
                       unsigned char out[32]);

/* Clé de session v6 : HKDF-SHA256(salt=nonce_c, IKM=ss,
 * info="cdsm-session-v6" ‖ iid_c ‖ iid_s). */
int cdsm_derive_session(const unsigned char *ss, size_t ss_len,
                        const unsigned char *salt, size_t salt_len,
                        const unsigned char *iid_c, const unsigned char *iid_s,
                        unsigned char out[32]);

/* Tags du handshake v6 (HMAC-SHA256 sous cdsm_keys.hs).
 * Le tag client couvre la version et sa propre requête ; le tag serveur
 * couvre tout le transcript, y compris le tag client. */
int cdsm_hs_client_tag(const unsigned char eph_c[32], const unsigned char nonce_c[16],
                       const unsigned char iid_c[16], unsigned char out[32]);
int cdsm_hs_server_tag(const unsigned char eph_c[32], const unsigned char nonce_c[16],
                       const unsigned char iid_c[16], const unsigned char tag_c[32],
                       const unsigned char eph_s[32], const unsigned char iid_s[16],
                       unsigned char out[32]);

/* Clé/IV de trame dérivés de la clé de session (proto v6) : HKDF-SHA256
   salt=nonce, IKM=session, labels "cdsm-frame-key-v6" / "cdsm-frame-iv-v6".
   L'IV reste indépendant de la clé (propriété D-12 conservée). */
int cdsm_derive_frame_key(const unsigned char session[32],
                          const unsigned char *nonce, size_t nonce_len,
                          unsigned char key[32]);
int cdsm_derive_frame_iv(const unsigned char session[32],
                         const unsigned char *nonce, size_t nonce_len,
                         unsigned char iv[CDSM_AES_GCM_IV_SIZE]);

#endif /* CDSM_CRYPTO_H */
