# libcdsm — conception du protocole v6

**Statut : implémentée (branche `v6`).** Document de conception validé le
2026-12-13, puis réalisé (étapes A, B, C, D). Les décisions de §11 sont celles
qui ont été appliquées. Validation : `make check` 12/0, ASan 12/0, TSan 12/0,
netns 25/0, install RC=0.

Objectif : fermer les deux restes de D-13 — **séparation de domaine des usages
du secret** et **secret transitoire (forward secrecy)** — en un seul bump de
protocole, `CDSM_PROTO_VERSION` 5 → **6**.

Les références `fichier:ligne` ci-dessous ont été lues dans le code de
`b71ce70` (v5).

---

## 1. Inventaire vérifié des usages du secret

Le secret étiré `cdsm_secret[32] = PBKDF2-HMAC-SHA256(token, sel, 600000)`
(`src/libcdsm.c:311`, `src/cdsm_crypto.c:80`) sert aujourd'hui à cinq
dérivations distinctes, pour **quatre usages** :

| # | Usage | Dérivation actuelle | Sites |
|---|---|---|---|
| 1 | Preuve d'appartenance au handshake | `SHA256(nonce16 ‖ secret)` | `src/handshake.c:345` (serveur), `src/scanlan.c:313` (client) |
| 2 | Clé AES-256 des snapshots | HKDF-SHA256(salt=nonce16, IKM=secret, info=`cdsm-key-v3`) | `src/refresh_dsm.c:71`, `src/jetons.c:123`, `src/refresh_shm.c:244` |
| 3 | IV GCM des snapshots | HKDF-SHA256(… info=`cdsm-iv-v3`) | mêmes sites |
| 4 | Tag HMAC du canal jeton (port+2) | `HMAC-SHA256(key=secret, nonce16)` tronqué 16 | `src/jetons.c:413` (vérif), `:518` (émission) |
| 5 | Noms de logs et de segment SHM | `SHA256("cdsmlog" ‖ secret)` (logs), `SHA256("cdsm-shm" ‖ secret)` (segment) | `src/logs.c:68`, `src/cdsm_crypto.c:102` |

Constats :

- **Aucune séparation de domaine réelle** : les usages 1, 5 partagent la
  primitive `SHA256(fixed_or_client_nonce ‖ secret)`, distingués seulement par
  la longueur du nonce (16 vs 8). Les usages 2/3 sont correctement séparés
  entre eux (D-12) mais pas des autres : rien n'empêche mathématiquement un
  recoupement si un site se trompait de label. Un seul secret porte tout.
- **Aucune forward secrecy** : les 4 usages dérivent directement du secret
  statique. Qui obtient le token (ou le `cdsm_secret` extrait d'un cœur) peut
  déchiffrer tout trafic capturé **antérieurement**, et forger toute preuve
  future. C'est le point que §3 de `SESSION_CONTEXT` laisse ouvert.
- Le handshake est un oracle en ligne pour qui connaît le protocole : le
  serveur répond à n'importe quel nonce. La limite de débit (§2z) borne la
  cadence, elle n'authentifie pas le client.

---

## 2. Objectifs et non-objectifs

**Objectifs v6**

1. Dériver chaque usage d'une **sous-clé distincte** d'un arbre HKDF enraciné
   dans le secret étiré (séparation de domaine).
2. Établir une **clé de session éphémère** par paire de nœuds lors du
   handshake (X25519 éphémère authentifié par la PSK) et chiffrer les
   snapshots avec elle : la compromission ultérieure du token ne déchiffre
   plus les sessions passées.
3. Faire du handshake une preuve **mutuelle** : le serveur ne répond plus à un
   client qui ne prouve pas la PSK (l'oracle disparaît pour les non-membres).
4. Un seul bump de protocole, refus explicite des clusters mixtes (mécanisme
   déjà en place depuis v2).

**Non-objectifs (restent ouverts, documentés)**

- **Argon2id** : remplacer PBKDF2 demanderait une dépendance (libargon2) ou du
  code vendu. Hors v6. Le coût par candidat reste 600 000 tours PBKDF2.
- **mTLS / PKI** : pas d'identité de nœud hors PSK partagée. Un porteur du
  token reste un membre légitime.
- **Protocole formellement vérifié** : la construction ci-dessous est un
  ECDHE-PSK maison à 1 aller-retour, pas Noise. À faire relire avant
  déploiement public.
- **Multicast/groupe** : le « broadcast » est en réalité N connexions unicast
  (`src/refresh_dsm.c:92`), donc une clé par destinataire est possible sans
  protocole de groupe. On en profite, on n'ajoute pas de distribution de clé
  de groupe.

---

## 3. Décision 1 — arbre de clés (séparation de domaine)

Le secret étiré `S` devient une **racine qui ne sert plus directement à
rien**. Au `cdsm_init`, juste après `cdsm_stretch_secret` et avant le premier
log / le premier thread (même emplacement que l'actuel `cdsm_secret_fingerprint`,
`src/libcdsm.c:320`), on dérive une fois :

```
K_hs    = HKDF-SHA256(salt="cdsm-v6", IKM=S, info="handshake")   32 o
K_token = HKDF-SHA256(salt="cdsm-v6", IKM=S, info="token-mac")   32 o
K_name  = HKDF-SHA256(salt="cdsm-v6", IKM=S, info="names")       32 o
```

et, pour les noms, deux sous-dérivations stables :

```
nom_log     = hex( HMAC-SHA256(K_name, "log")[0..32] )
nom_segment = hex( HMAC-SHA256(K_name, "shm")[0..32] )
```

Remplacements aux sites :

| Avant | Après |
|---|---|
| `cdsm_hash_nonce_secret(nonce16, secret)` (handshake) | `HMAC-SHA256(K_hs, DOMAIN_HS ‖ nonce16)` (voir §4) |
| `cdsm_hmac_tag(nonce, secret)` (jeton) | `HMAC-SHA256(K_token, nonce)[0..16]` — la séparation de domaine est portée par la clé |
| `cdsm_hash_nonce_secret("cdsmlog", secret)` | `HMAC-SHA256(K_name, "log")` |
| `cdsm_hash_nonce_secret("cdsm-shm", secret)` | `HMAC-SHA256(K_name, "shm")` |
| `cdsm_derive_key/iv(nonce, secret, labels v3)` | HKDF(salt=nonce, IKM=**session**, labels v6) (§5) |

Propriétés : les trois sous-clés sont indépendantes (HKDF), un site qui
réutilise le mauvais label produit une valeur sans rapport avec les autres.
`K_name` reste **stable entre redémarrages** (même token/CIDR/port → même nom
de segment), ce qui est requis par D-6/R-12.

**Point d'attention** : `cdsm_secret_fingerprint()` est appelée avant le
`calloc` de l'instance et au `cdsm_cleanup` (`src/libcdsm.c:320`, `:684`).
L'arbre doit donc être dérivé au même endroit et rester disponible jusqu'au
cleanup, puis `OPENSSL_cleanse` sur `S`, `K_hs`, `K_token`, `K_name`.

Le secret étiré reste nécessaire : c'est l'IKM de l'arbre. Il ne doit plus
être utilisé directement ailleurs.

---

## 4. Décision 2 — handshake v6 : ECDHE-PSK à 1 aller-retour

### 4.1 Pourquoi c'est possible malgré le « broadcast »

Le handshake est déjà pair-à-pair et le scan est systématique (chaque nœud
sonde chaque pair toutes les 10 s). La diffusion de snapshots est N unicast
TCP. Une clé de session par paire suffit donc à couvrir **tous** les canaux
de données, sans distribution de clé de groupe.

Invariant central :

> Un nœud n'émet un snapshot vers un pair qu'avec une session qu'il a
> lui-même établie lors d'un handshake avec ce pair. Le pair, serveur ou
> client dans cet échange, possède forcément la même clé.

Corollaire : pas besoin d'initier un handshake depuis le chemin d'envoi, ni de
fallback PSK. Si la session manque ou a expiré, on saute le pair ce tour-ci ;
le prochain scan la rétablit, et `pending_init` réessaie.

### 4.2 Format sur le fil

```
client -> serveur  [u32 version=6][32 eph_c][16 nonce_c][16 iid_c][32 tag_c]  100 o
serveur -> client  [32 eph_s][16 iid_s][32 tag_s]                               80 o

tag_c = HMAC-SHA256(K_hs, "cdsm-hs-c6" ‖ LE32(version) ‖ eph_c ‖ nonce_c ‖ iid_c)
T     = "cdsm-hs-s6" ‖ LE32(version) ‖ eph_c ‖ nonce_c ‖ iid_c ‖ tag_c ‖ eph_s ‖ iid_s
tag_s = HMAC-SHA256(K_hs, T)
```

- `eph_*` : clé publique X25519 éphémère (32 o), générée par connexion.
- Le serveur **vérifie `tag_c` avant de répondre**. Un client qui ne connaît
  pas la PSK n'obtient rien : l'oracle hors-ligne « le serveur répond à
  n'importe quel nonce » disparaît pour les non-membres. La limite de débit
  (§2z) reste utile contre les floods de connexions, pas contre l'oracle.
- Le client vérifie `tag_s` en temps constant (`CRYPTO_memcmp`, pas `memcmp` :
  à corriger aussi au passage dans `src/scanlan.c:314`).
- Les tags couvrent la version et tout le transcript : pas de downgrade, pas
  d'échange de clé sans authentification.

### 4.3 Dérivation de session

```
ss      = X25519(eph_c_priv, eph_s)          (32 o, rejet si tout-à-zéro)
session = HKDF-SHA256(salt = nonce_c,
                      IKM  = ss,
                      info = "cdsm-session-v6" ‖ iid_c ‖ iid_s)   32 o
```

Les deux côtés effacent `eph_*_priv`, `ss` et les buffers intermédiaires dès la
dérivation (`OPENSSL_cleanse`).

### 4.4 Coût

+64 octets par requête, +32 par réponse, une génération X25519 et un DH par
connexion. Le scan fait un handshake par pair toutes les 10 s : coût
négligeable (X25519 ≈ dizaines de µs), très loin du KDF de démarrage.
Depuis HS-1 (2026-12-14), la lecture a une deadline absolue de 2 s par
connexion (`CDSM_HS_READ_TIMEOUT_MS`) et jusqu'à 16 connexions sont servies
concurremment par `poll()` ; le connect client reste à 800 ms.

---

## 5. Décision 3 — snapshots chiffrés par session

`broadcast_shm_to_cluster` (`src/refresh_dsm.c:44`) et le flush de
`pending_init` (`src/jetons.c:119`) construisent **une** frame compressée +
chiffrée, puis l'envoient à N pairs.

Nouveau schéma :

1. Compresser **une fois** (coût dominant).
2. Pour chaque pair : copier la clé de session (32 o) sous verrou, générer un
   nonce, dériver `key/iv = HKDF(session, salt=nonce, info="cdsm-frame-key-v6"
   / "cdsm-frame-iv-v6")`, chiffrer le buffer compressé, émettre.
3. Header inchangé : `[epoch 8][orig_size 4][cipher_size 4][nonce 16]`.

Côté réception (`src/refresh_shm.c:243`), la session est choisie par **IP
source** du socket accepté, pas par le contenu. Pas de session ou tag GCM
invalide ⇒ trame rejetée (`stat_decrypt_fail`, log rate-limité), jamais de
fallback.

Conséquences :

- Une frame ne peut plus être rejouée vers un autre pair (clé différente).
- Compromission ultérieure de la PSK : les sessions passées (clés éphémères
  détruites) ne déchiffrent plus rien.
- Prix : N chiffrements AES-GCM au lieu d'un, et un buffer par destinataire
   (le buffer compressé reste partagé, seule la sortie chiffrée est par pair).

### Canal jeton (port+2)

Reste sur `K_token` (HMAC sur nonce), **sans** session : c'est une preuve
d'appartenance de 16 octets sur un nonce aléatoire, pas une charge utile
chiffrée. Un échantillon ne permet rien, et la forward secrecy n'a pas de sens
pour un MAC. Cela évite au listener jeton de tenir un état de session.

---

## 6. État de session : cycle de vie et concurrence

Structure (une entrée par IP de pair) :

```c
typedef struct {
    char          ip[16];
    unsigned char iid[CDSM_IID_SIZE];   /* instance du pair au moment de la session */
    unsigned char key[2][32];           /* 0 = courante, 1 = précédente (grâce) */
    uint64_t      born_ms[2];           /* horloge monotone */
    int           have[2];
} cdsm_session_t;
```

- Table bornée (256 entrées, comme les pairs), protégée par un **rwlock
  dédié** (`cdsm_sessions_rwlock`). Les clés sont **copiées** hors du verrou ;
  aucun pointeur n'est rendu.
- **Expiration** : `CDSM_SESSION_TTL_MS` défaut 30 s (3 intervalles de scan).
  Entrée expirée = effacée + `OPENSSL_cleanse`. Le emplacement « précédente »
  ne sert qu'à absorber les courses d'établissement (voir ci-dessous), TTL plus
  court (10 s).
- **Handshake simultané dans les deux sens** : A scanne B et B scanne A au
  même instant produisent deux clés `k1`, `k2`. Les deux côtés les stockent
  (courante + précédente) dans un ordre qui peut différer. À la réception, on
  essaie **courante puis précédente** ; à l'émission, la plus récente. Aucune
  négociation supplémentaire.
- **Redémarrage d'un pair** (iid différente au scan) : toutes ses sessions sont
  invalidées et effacées ; le pair est ré-enfilé dans `pending_init` (mécanisme
  existant).
- **Arrêt** : `cdsm_cleanup` efface toute la table après le join des threads.
- **Pas d'état créé par un non-membre** : `tag_c` est vérifié **avant** toute
  allocation d'entrée. Un flood de connexions invalides ne remplit pas la
  table ; il est borné par le quota handshake (§2z).
- **Auto-handshake** (le nœud sonde sa propre IP canonique) : session vers
  soi-même créée puis jamais utilisée pour l'envoi ; on peut la refuser
  explicitement pour économiser une entrée.

Nouveaux compteurs R-28 : `sessions_etablies`, `sessions_expirees`,
`trames_sans_session`, `handshakes_tag_rejetes`. Journalisés au cleanup.

---

## 7. Ce que v6 ferme, et ce qu'il ne ferme pas

**Fermé**

- Séparation de domaine : chaque usage a sa sous-clé, plus de primitive
  partagée entre preuve et noms.
- Forward secrecy des snapshots : la clé de chiffrement vient d'un DH
  éphémère, détruit après la session. Compromission ultérieure du token →
  aucun déchiffrement rétroactif des snapshots capturés.
- Oracle handshake : un non-membre n'obtient plus de réponse (donc plus
  d'échantillon vérifiable hors-ligne), en plus du quota existant.
- Preuve mutuelle : le serveur sait que le client connaît la PSK avant de
  dépenser un DH.

**Toujours ouvert (assumé)**

- Un porteur du token est un membre légitime, sans identité par nœud : pas
  d'audit « qui a émis quoi » au-delà de l'IP, pas de révocation individuelle.
- **Compromission du token pendant la session** : l'attaquant peut
  s'authentifier et établir ses propres sessions (nouveau trafic), mais pas
  déchiffrer le trafic passé.
- Argon2id, mTLS, protocole formellement vérifié : hors v6.
- Le payload SHM reste non sérialisé (R-11) : endianness et layout identiques
  requis.
- **Rejeu d'un hello valide (HS-2)** : sans cache des `nonce_c`/`eph_c`, un
  `tag_c` capturé peut être rejoué depuis une autre IP ; le serveur stocke
  alors une session que l'attaquant ne peut pas dériver (éphémère privé client
  détruit). Effet limité à la rotation de la table de sessions en attaque
  distribuée et au coût X25519. Assumé ; fermeture ultérieure possible via une
  confirmation de clé client (bump de protocole).

---

## 8. Migration et exploitation

- `CDSM_PROTO_VERSION` 5 → 6. Les deux sens de mélange sont rejetés au
  handshake avec log explicite (mécanisme v2→v5 inchangé). **Montée
  coordonnée obligatoire** ; aucun mode de compatibilité, aucune négociation.
- Configuration inchangée : token, CIDR, port, taille SHM. Les noms de log et
  de segment changent (nouvelle dérivation `K_name`) : les anciens fichiers de
  log ne sont plus réutilisés, le segment est recréé. À documenter dans la
  note de version.
- Retour arrière : redéployer v5 partout. Aucune donnée persistante n'est
  concernée (les sessions sont en mémoire).
- Observabilité : les compteurs §6 doivent permettre de distinguer « pas
  encore de session » (normal au démarrage) de « tag invalide » (token
  différent ou attaque).

---

## 9. Plan de mise en œuvre (proposé)

Découpage interne d'un même bump v6, chaque étape testable :

| Étape | Contenu | Fichiers principaux |
|---|---|---|
| **A. Arbre de clés** | HKDF à trois labels, dérivation à l'init, effacement, migration des sites 1/4/5, KATs | `cdsm_crypto.[ch]`, `handshake.c`, `jetons.c`, `logs.c`, `libcdsm.c` |
| **B. Handshake X25519** | format 100/80 o, tags de transcript, vérif constante, stockage de session (courante/précédente), TTL | `handshake.c`, `scanlan.c`, nouveau `sessions.[ch]`, `cdsm_proto.h` |
| **C. Snapshot par session** | compression une fois, chiffrement par destinataire, sélection par IP source, compteurs | `refresh_dsm.c`, `jetons.c`, `refresh_shm.c` |
| **D. Docs et CI** | README (formats, limites, env), `SESSION_CONTEXT` §2/§3/§6, `ci/`, KAT X25519 | docs, `ci/` |

Ordre conseillé : A → B → C → D dans une branche dédiée ; **ne pas pousser A
seul** (il casse le fil sans établir la session), sauf si l'on accepte un
v6 partiel non déployable.

---

## 10. Tests et contre-preuves

**Unitaires (`make check`, aujourd'hui 10 tests)**

- KAT HKDF v6 : les trois sous-clés sur un vecteur fixe ; deux labels
  différents ⇒ valeurs différentes ; `K_name` stable.
- KAT X25519 (RFC 7748) et rejet d'un point tout-à-zéro.
- Handshake : transcript altéré (version, `eph_c`, `iid`, `tag_c`) ⇒ échec ;
  client sans PSK ⇒ **aucune réponse** (oracle fermé) ; réponse rejouée d'une
  autre IP ⇒ tag invalide.
- Session : courante et précédente acceptées, expirée refusée, redémarrage
  (iid change) invalide, effacement au cleanup.
- Snapshot : frame chiffrée pour A rejetée chez B ; nonce réutilisé avec une
  autre session ⇒ clé différente.

**netns (`tests/netns`, aujourd'hui 25 scénarios)**

- S1/S3 inchangés : la convergence et le redémarrage rapide doivent passer
  avec les sessions (régression de base).
- Nouveau S11 : deux nœuds convergent, puis on force l'expiration des sessions
  (TTL court via env) ; la diffusion reprend au scan suivant, pas de blocage.
- Nouveau S12 : un client sans PSK martèle le handshake ; aucun membre n'est
  perturbé, compteur `handshakes_tag_rejetes` > 0, service normal pour les
  vrais pairs.

**Contre-preuves** : pour chaque test, révoquer le correctif dans une copie de
`src` et vérifier le FAIL attendu (méthode §7 de `SESSION_CONTEXT`).

**Sanitizers / fuzz** : ASan/TSan sur la suite complète (la table de sessions
est un nouveau point de course) ; le fuzzing du parseur doit couvrir les
nouvelles tailles 100/80 et un header de snapshot inchangé.

---

## 11. Décisions validées (2026-12-13)

Les cinq points ont été arbitrés par Cloud4t0r :

1. **Périmètre** : tout en v6 — A (arbre de clés) + B (handshake X25519 +
   sessions) + C (snapshots par session). Pas de v7 séparé.
2. **TTL de session** : **30 s** (3 intervalles de scan), clé précédente
   conservée 10 s pour absorber les courses d'établissement.
3. **X25519** : OpenSSL **≥ 1.1.1** requis, documenté dans le README. Pas de
   repli vers une version antérieure.
4. **Vérification de `tag_c`** : oui — un client sans PSK n'obtient plus aucune
   réponse. Le diagnostic d'un token faux devient « silence » au lieu d'une
   réponse invalide ; c'est le comportement voulu, à documenter.
5. **Argon2id** : **après v6**. v6 ferme la forward secrecy et la séparation de
   domaine ; Argon2id ne change que le coût du PBKDF2. **Fait en v7**
   (2026-12-13) : Argon2id 64 MiB / t=3 / p=1, sel KDF v2, proto bumpé à 7.

Conséquence de plan : les étapes A, B et C atterrissent sur une **branche
dédiée**, et ne sont poussées qu'une fois v6 complet et vert — une étape
intermédiaire n'est pas déployable (même version, formats incomplets).


---

## 12. Estimation

Ordre de grandeur, hors revue : **4 à 5 jours** de travail effectif —
A ≈ 0,5 j, B ≈ 1,5 j, C ≈ 1,5 j, D + tests/contre-preuves ≈ 1 j. Le risque
principal est l'état de session (concurrence, expiration, redémarrage), pas la
cryptographie.
