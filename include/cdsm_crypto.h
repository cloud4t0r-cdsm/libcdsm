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

/* Dérive la clé AES-256 (32 octets) : HKDF-SHA256, sel=nonce, IKM=secret
   étiré (cdsm_secret), label "cdsm-key-v3" (D-12/D-13). */
int cdsm_derive_key(const unsigned char *nonce, size_t nonce_len, unsigned char key[32]);

/* Dérive l'IV GCM (12 octets) : HKDF-SHA256, sel=nonce, IKM=secret étiré,
   label "cdsm-iv-v3" — indépendant de la clé (D-12). */
int cdsm_derive_iv(const unsigned char *nonce, size_t nonce_len, unsigned char iv[CDSM_AES_GCM_IV_SIZE]);

/* ================================================================
 * D-13 : étirement du token en secret de cluster.
 *
 * Le token est le matériau racine du cluster (handshake, clé/IV, HMAC
 * jeton, noms de logs). Vérifié par des primitives rapides, c'est une
 * oracle de brute-force hors-ligne pour quiconque capture un échantillon.
 * cdsm_stretch_secret applique PBKDF2-HMAC-SHA256 (CDSM_KDF_ITERATIONS)
 * avec un sel dérivé du CIDR normalisé + port : identique sur tous les
 * nœuds, propre à chaque cluster. Appelé UNE fois au cdsm_init — coût
 * unique au démarrage, zéro par handshake (le scan sonde chaque IP du
 * CIDR, un KDF lent par handshake casserait la découverte).
 * ================================================================ */
#define CDSM_SECRET_SIZE 32
#define CDSM_KDF_ITERATIONS 600000

/* Etire token+cidr+port dans out (32 o). Retourne 0 si OK, -1 sinon
   (CIDR invalide, PBKDF2 en échec). */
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

#endif /* CDSM_CRYPTO_H */
