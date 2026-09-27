# Audit de sécurité et de stabilité — libcdsm v1.0.0

**Périmètre :** `src/*.c`, `include/*.h`, protocol, crypto, threading
**Méthodologie :** Lecture source complète, traçage des flux, vérification des verrous, mapping CWE
**Date :** 27 septembre 2026

---

## Résumé exécutif

| Sévérité | Nb |
|----------|----|
| **Critique** | 0 |
| **Haute** | 6 |
| **Moyenne** | 5 |
| **Basse** | 4 |

Le système est fonctionnel et réalise la synchronisation distribuée annoncée (découverte, émission, réception, jeton, chiffrement). Les vulnérabilités principales résident dans la **concurrence** (6 bugs dans le nouveau code de purge dynamique) et dans les **garanties cryptographiques** (clé déterministe, CBC sans MAC). Aucune faille critique (perte de données garantie ou exécution distante) n'a été identifiée dans le mode d'usage local actuel.

---

## HAUTE

### H‑1 — Use‑After‑Free / Double‑Free dans `purge_ip` (CWE‑362, CWE‑415, CWE‑416)

**Fichier :** `src/refresh_dsm.c:44‑58`  

`purge_ip` libère l'entrée `open_ips[idx]`, décale les éléments suivants et décrémente `count` **sans acquisition de WRLOCK**. Simultanément, le thread `update_ips` (`scanlan.c:332‑358`) peut `free`/`realloc` `open_ips` sous WRLOCK. Résultat : pointer invalide → use‑after‑free ou double‑free en cas de superposition temporelle.

**Recommandation :**
```c
/* purge_ip — avant la free/decro */
cdsm_wrlock_acquire(shm_info);
/* ... free(open_ips[idx]), memmove, count-- ... */
cdsm_wrlock_release(shm_info);
```
Adapter `broadcast_shm_to_cluster` pour appeler `purge_ip` **sous WRLOCK** ou utiliser une file de purge traitée dans le tick de `update_ips`.

---

### H‑2 — `fail_count` réinitialisé à chaque diffusion → purge inopérante (CWE‑563)

**Fichier :** `src/refresh_dsm.c:99‑101` vs `L138‑142`

Le compteur `ip_infos[i].fail_count` est remis à `0` à chaque appel de `broadcast_shm_to_cluster`. Le seuil `>= 3` (L140) est donc **jamais atteint**. La fonctionnalité « purge des nœuds injoignables » est du code mort.

**Recommandation :**

Ne réinitialiser `fail_count` que si la connexion au nœud a **réussi** :
```c
if (send_to_node(ip) == 0) {
    ip_infos[i].fail_count = 0;
} else {
    ip_infos[i].fail_count++;
    if (ip_infos[i].fail_count >= 3) purge_ip(ip);
}
```

---

### H‑3 — Désalignement d'index entre `local_ips` et `ip_infos` (CWE‑805)

**Fichier :** `src/refresh_dsm.c:137‑139, 154`

`find_ip_index(ip, local_count, local_ips)` retourne l'index dans la **copie locale** `local_ips`, qui est ensuite appliqué à `ip_infos[]` (parallèle à `open_ips`). Après un `purge_ip` qui décale `open_ips`, l'index pointe vers la **mauvaise IP** dans `ip_infos` → mauvais nœud incrémenté.

**Recommandation :** Changer `find_ip_index` pour chercher dans `open_ips` directement (sous RDLOCK), ou synchroniser `local_ips` et `ip_infos` après chaque purge.

---

### H‑4 — Clé/IV dérivées de façon déterministe du token (CWE‑329, CWE‑323)

**Fichier :** `src/cdsm_crypto.c`, utilisé dans `compress_mem.c` / `uncompress_mem.c`

La clé AES‑256 et l'IV 16 octets sont dérivées par `SHA‑256(token)` (ou variante). Le token est un seul octet transmis en clair. Un attaquant passif qui intercepte deux sessions successives obtient **la même clé**, et l'IV fixe permet un comparatif cribler/diff.

**Recommandation :**
- Inclure `timestamp` + `random‑16‑octets` (généré par `RAND_bytes()`) dans la dérivation.
- Transmettre l'IV en tête de chaque bloc (16 o, pas de secret) — pratique standard AES‑CBC.
- Introduire un nonce ECDH (ou au minimum un counter) pour renouveler la clé.

---

### H‑5 — AES‑256‑CBC sans MAC : vulnérabilité à la bit‑flipping (CWE‑327)

**Fichier :** `src/compress_mem.c`, `src/uncompress_mem.c`

Le mode CBC sans HMAC (Encrypt‑then‑Mac absent) autorise la modification ciblée de blocs chiffrés pour altérer le plaintext sans invalider le padding. Sur un cluster LAN, un nœud compromis peut corrompre la SHM d'un pair.

**Recommandation :**
- Basculer sur **AES‑256‑GCM** (AEAD, nonce unique par message) :
```c
EVP_CIPHER_CTX_set_auth_tag(ctx, mac, 16);  // GCM
```
- Ou garder CBC + `HMAC‑SHA256(data, key_mac)` où `key_mac = SHA256(key_enc ⊕ 0x02)`.
- Vérifier le tag **avant** la décompression.

---

### H‑6 — Amplification zlib : 64 Mo compresse → décompresse illimitée (CWE‑770, CWE‑400)

**Fichier :** `src/uncompress_mem.c` (appelé depuis `refresh_shm.c`)

Le cap de 64 Mo s'applique au payload **compressé**. Le contenu décomprimé n'est pas borné avant l'allocation. Un paquet de 64 Mo contenant une séquence répétée peut provoquer une allocation de plusieurs Go sur le nœud récepteur (allocation of resources without limits → OOM / crash).

**Recommandation :**
```c
uLong dest_len = expected_shm_size + 1;  // borne dure
if (uncompress(out, &dest_len, in, in_len) != Z_OK || dest_len > expected_shm_size) {
    goto error;
}
```
Définir `#define CDSM_MAX_UNSIZE (256 * 1024 * 1024)` et valider avant `uncompress`.

---

## MOYENNE

### M‑1 — `realloc` / `calloc` non vérifiés (CWE‑476)

**Fichier :** `src/refresh_dsm.c:93‑101`

Sur échec d'allocation, `ip_infos` vaut `NULL`, puis accès `ip_infos[i]` à L100/L138 → NULL pointer dereference.

**Recommandation :** `if (!ip_infos) { log_error; cleanup; return -1; }`

---

### M‑2 — Jeton transmis en clair (CWE‑319)

**Fichier :** `src/jetons.c` (écoute `port+2`), `src/handshake.c` (port+1)

L'octet `'1'` qui indique l'émission du jeton est visible par tout le LAN. Un sniffer peut identifier le leader et le timestamp de change de jeton.

**Recommandation :** Intégrer le jeton dans le champ du handshake chiffré, ou au minimum l'envoyer avec un tag HMAC.

---

### M‑3 — CRC32 comme seul contrôle d'intégrité (CWE‑328)

**Fichier :** `src/refresh_dsm.c` (détecteur de changements), struct `dsm_block`

CRC32 est non cryptographique (2³²) et vulnérable à la collision volontaire. En complément de H‑5, l’AEAD ou le HMAC rend ce CRC redondant et peut être supprimé.

**Recommandation :** Supprimer CRC32 après passage à GCM/HMAC ; le tag AEAD couvre l'intégrité.

---

### M‑4 — Pas de rotation de clé (CWE‑324)

**Fichier :** `src/cdsm_crypto.c`, `src/jetons.c`

La clé AES est constante pour toute la durée de vie du token. Plus le cluster tourne longtemps, plus le corpus chiffré exposé avec la même clé augmente.

**Recommandation :** Dériver une clé éphémère à chaque acquisition de jeton (nouveau SHA‑256 avec timestamp), ou imposer `cdsm_key_reshuffle()` après N blocs.

---

### M‑5 — `cdsm_recv_block` : lecture out‑of‑bounds potentielle (CWE‑125)

**Fichier :** `src/protocol.c`

`recv_all` lit le `payload_len` (4 octets BE), alloue `payload_len` octets, puis les lit. Si `payload_len > 64 MiB`, l'allouation échoue mais le path d'erreur ne ferme pas la socket. Plus gravement, si le buffer passe à `uncompress_mem` avec `dest_len` mal validé, lecture out‑of‑bounds possible.

**Recommandation :** Valider `payload_len < CDSM_MAX_BLOCK_SIZE` **avant** l'allocation ; fermer la socket sur échec d'`alloc`.

---

## BASSE

### L‑1 — Fuite mémoire : `ip_infos` jamais libéré (CWE‑401)

**Fichier :** `src/refresh_dsm.c:32` vs `src/libcdsm.c:368`

`cdsm_cleanup` libère `open_ips` mais pas `ip_infos` (statique dans un trad. unit distinct). À chaque cycle init/cleanup, un bloc fuite.

**Recommandation :** Ajouter `void cdsm_free_ip_infos(void)` appelé dans `cdsm_cleanup`.

---

### L‑2 — Fuites `local_ips` / `cipher` dans les retours précoces (CWE‑401)

**Fichier :** `src/refresh_dsm.c:113‑121`

Les gardes `if (!cipher) return -1;` et `if (!obuf) return -1;` ne libèrent pas `local_ips` (allouée L102) ni `cipher` (le cas échoué).

**Recommandation :** Pattern goto/cleanup :
```c
error:
    free(local_ips);
    free(cipher);   /* si allouée */
    return -1;
```

---

### L‑3 — Absence de fichier `LICENSE`

Le projet ne distribue ni `LICENSE` ni mention de licence dans `configure.ac` ou le Makefile. Le statut de réutilisation est ambigu pour les dérivés.

**Recommandation :** Choisir et inclure une licence (MIT, Apache‑2.0, ou GPL‑2.0), ajouter un en-tête de licence à chaque fichier source.

---

### L‑4 — Ports fixes dérivés : `port`, `port+1`, `port+2`

**Fichier :** `src/libcdsm.c`, `src/jetons.c`, `src/handshake.c`

Aucune option de configuration des ports dérivés. Si l'un des trois ports est occupé, la lib échoue silencieusement (ou partiellement) avec un message d'`bind()` peu explicite sur le port concerné.

**Recommandation :** Exposer `cdsm_set_ports(base, handshake, jeton)` dans l'API, ou documenter clairement le schéma dans la doc de `cdsm_init`.

---

## Actions recommandées (ordre prioritaire)

| Priorité | Action | Effort |
|----------|--------|--------|
| 1 | Fixer H‑1 + H‑2 + H‑3 (concurrence refresh_dsm.c) | ~1 jour |
| 2 | Passer à AES‑256‑GCM (remplacer H‑4 + H‑5 + M‑3 en un coup) | ~2 jours |
| 3 | Border `uncompress` (H‑6) + valider `recv_block` (M‑5) | ~0,5 jour |
| 4 | Corriger M‑1, L‑1, L‑2 (fuites) | ~0,5 jour |
| 5 | Ajouter `LICENSE`, documenter le schéma de ports | ~0,5 jour |

**Total estimé : ≈ 4,5 jours.**

---


