# libcdsm — contexte de session

**Mis à jour le 2026-10-03.** Document de reprise pour une session future.
État du travail, décisions prises, ce qui est vérifié, ce qui reste à faire.

Branche `main`. Derniers commits :
`fix(cluster): detecter un redemarrage par identite d'instance (proto v2)`,
puis `fix(shm): copie sous semaphore avant broadcast + MSG_NOSIGNAL (D-3, D-4)`.

---

## 1. Ce que fait la bibliothèque

Synchronisation d'un segment de mémoire partagée POSIX entre machines d'un LAN.

API publique : deux fonctions.

```c
cdsm_shm_info_t *cdsm_init(const char *token, const char *cidr, int port, size_t shm_size);
void cdsm_cleanup(cdsm_shm_info_t *inst);
```

L'application écrit directement dans `inst->shm_ptr` sous `inst->shm_sem`.

Mécanique : scan CIDR → handshake sur `port+1` → élection de l'IP minimale →
détection de mutation par CRC32 toutes les 100 ms → diffusion compressée (zlib)
et chiffrée (AES-256-GCM) sur `port`, jeton signé HMAC sur `port+2`. Ports
`port`, `port+1`, `port+2`.

Points de conception reconnus comme bons : monotonie de l'epoch comme
mécanisme anti-régression, GCM avec nonce inline, `cdsm_flush_pending_init`
qui ne tient pas le mutex pendant les I/O réseau.

---

## 2. Défauts corrigés

### a) Détection de redémarrage par identité d'instance — protocole v2

`src/handshake.c` (réécrit), `src/scanlan.c`, `src/peers.c` (nouveau),
`include/cdsm_peers.h` (nouveau), `include/cdsm_proto.h`, `src/libcdsm.c`.

Chaque `cdsm_init` génère 16 octets aléatoires (`cdsm_local_iid`), échangés au
handshake :

```
client -> serveur : [u32 version][16 nonce][16 iid_client]   36 o
serveur -> client : [32 SHA256(nonce||token)][16 iid_serveur] 48 o
```

Un pair qui redémarre garde son IP mais présente une nouvelle iid → ré-enfilé
dans `pending_init` **même si aucun scan n'a observé son absence**, cas d'un
downtime plus court que l'intervalle de scan de 10 s.

`cdsm_peers_replace_locked` compare les iid avant le remplacement, sous WRLOCK.
La table `cdsm_peer_t` unifie les trois anciens tableaux parallèles
`open_ips` / `ip_infos` / `cdsm_token_fail_counts` — ce qui ferme aussi **D-2**
(le `old_count` fantôme qui causait un `strcmp(ip, NULL)`).

**RUPTURE DE COMPATIBILITÉ** : `CDSM_PROTO_VERSION` 1 → 2. Deux nœuds de
versions différentes se rejettent, **la montée doit être coordonnée sur tout le
cluster**.

### b) Copie sous sémaphore avant broadcast — D-3

`src/refresh_dsm.c`. `broadcast_shm_to_cluster` compressait `shm_ptr` **sans
`sem_wait`** : l'application écrivait pendant que zlib lisait, et les pairs
recevaient une image mi-ancienne mi-nouvelle. Le CRC32 de contrôle ne protégeait
pas, il est calculé *avant* que le contenu puisse changer. La copie se fait
maintenant sous sémaphore, sur le modèle déjà utilisé par
`cdsm_flush_pending_init`.

### c) `MSG_NOSIGNAL` partout — D-4

`src/protocol.c`, `src/handshake.c`, `src/scanlan.c` (`src/jetons.c` l'avait
déjà). Un pair qui ferme la connexion entre notre `connect()` et notre écriture
tuait le processus par SIGPIPE. C'est un comportement normal en cluster
distribué, pas une erreur fatale.

### d) Noms de segment porteurs du port

`/cdsm_shm_<token>_<port>`. Aligne le code sur l'identité de cluster du README.
Corrige **D-6** (un `cdsm_cleanup` supprimait les noms encore utilisés par un
pair local) et **D-6 bis** (le `memset` d'init effaçait l'état d'un processus
local vivant).

### e) Filets et divers

- `CDSM_INIT_TIMEOUT_MS` (défaut 30 s) borne l'attente de `cdsm_init` : un
  nœud orphelin rend la main au lieu de bloquer en silence (**D-9**).
- `read_exact` / `write_exact` factorisés, `SO_RCVTIMEO` 2 s sur le listener
  handshake : un client qui se connecte puis se tait ne bloque plus la découverte.
- Nonce du handshake : `rand()` → `RAND_bytes` (**D-10**).
- Le `type` du header de frame est vérifié à la réception (il ne l'était pas).

---

## 3. Défauts encore ouverts

| # | Défaut | Fichier | Priorité |
|---|---|---|---|
| **D-1** | **Un seul nœud se détecte lui-même 108 à 209 fois** sur un `/24` loopback (mesuré). Le listener handshake bind sur `INADDR_ANY` alors que le listener de données bind sur l'IP locale. Toute machine ayant 2 IP dans le CIDR s'auto-enregistre comme pair et se diffuse à elle-même. | `src/handshake.c:34` | 🔴 P0 |
| **D-5** | **Deadlock permanent si un processus meurt tenant le sémaphore.** `shm_sem` est un sémaphore POSIX nommé exposé à l'application. Un `kill -9` pendant une écriture le laisse verrouillé → les 3 threads internes bloqués à jamais. | `include/cdsm_shm.h`, `src/cdsm_test_shared.h` | 🔴 P0 |
| **D-8** | `pthread_create` (×5), `malloc`, `strdup` non vérifiés. | `src/libcdsm.c:239`, `src/scanlan.c`, `src/jetons.c` | 🟠 P1 |
| **D-7** | `localtime()` non thread-safe appelé par 6 threads. | `src/logs.c:50` | 🟠 P1 |
| **D-11** | `umask(0)` modifie l'umask du processus appelant ; segments et logs créés en `0666`, token en clair dans les noms de fichiers. | `src/logs.c:30` | 🟠 P1 |
| **D-14** | `shm_size` absent du header : deux nœuds de tailles différentes tronquent silencieusement. Même oubli localement avec `ftruncate` inconditionnel. | `src/refresh_shm.c:169` | 🟡 P2 |
| **D-12** | Clé et IV dérivés du même hash : `IV = SHA256(nonce‖token)[0..11]` est un préfixe de la clé. Correctif : HKDF avec deux labels. | `src/cdsm_crypto.c:16` | 🟡 P2 |
| **D-13** | **Le handshake est une oracle de brute-force hors-ligne.** Serveur sans état : l'attaquant choisit son nonce et teste ses dictionnaires à vitesse maximale, sans limite de débit ni facteur de travail. Le README propose « remplacer par HMAC » — **ça n'aide pas**, c'est aussi bruteforcable. Seul un KDF lent (Argon2/PBKDF2) ou mTLS aide. | `src/handshake.c` | 🟡 P2 |

### Non résolu : le core dump non reproduit

Un `core dump` observé une fois sur un nœud lancé seul. **Jamais reproduit**,
ni en relançant le même scénario, ni sous ASan sur 150 s. Le mécanisme le plus
plausible était la désynchronisation `count`/`old_count` (D-2, corrigé depuis),
mais **c'est une hypothèse, pas un fait**.

### Risque résiduel le plus sérieux : collision d'epoch

Un nœud relancé démarre à `epoch=1`, `shm_initialized=0`. S'il écrit avant tout
push, il passe à `epoch=2` et `shm_initialized=1`. Si son pair est précisément à
`epoch=2`, le snapshot est **rejeté** (`incoming_epoch == local && initialized`)
→ divergence **définitive**, sans blocage ni log d'erreur, les deux nœuds
tournant avec un état faux. **Non couvert** : garantir l'alignement exact
demande de l'instrumentation.

---

## 4. Tests

### `tests/unit/` — tests unitaires

```sh
cd tests/unit && make        # compile et execute
make asan                    # rejoue sous ASan + UBSan
make torn-bench              # calibration de la fenetre de dechirure (D-3)
```

`test_protocol.c` : 11 assertions (SIGPIPE, aller-retour, rejet magic /
version / type / payload_len aberrant / CRC corrompu).
`torn_bench.c` : banc d'essai de la fenêtre de lecture déchirée, ~86 % de
lectures non verrouillées qui voient un motif mélangé.

### `tests/netns/` — intégration sur netns

```sh
cd tests/netns && ./run_tests.sh          # 13 PASS / 0 FAIL, ~7 min
```

6 scénarios : convergence (S1), pureté de topologie (S2), redémarrage rapide
(S3), contrôle scan intermédiaire (S4), lecture déchirée (S6), arrêt propre (S5).
S5 **doit rester dernier** : il arrête les nœuds, sinon les scénarios suivants
tourneraient avec des processus morts et leurs assertions seraient *vacuously*
vraies.

`CDSM_LAB_LIBDIR` pointe la suite vers une autre compilation de la bibliothèque —
c'est ainsi qu'on démontre qu'un test détecte réellement son défaut.

### Contre-preuves : chaque test échoue sans son correctif

| Test | Avec le correctif | Défaut réintroduit |
|---|---|---|
| S3 (détection iid) | PASS | **FAIL** — B bloqué 30 s, `epoch=1` pendant que le pair est à `epoch=5` |
| S6 (lecture déchirée) | 0 déchirure / 159 réceptions | **52 déchirures / ~110** — `pat=36363636363535` |
| `test_protocol` | 11 PASS | **FAIL** — « SIGPIPE a ete delivre au handler » |

S6 a demandé trois itérations avant de pouvoir échouer : `pad` de 1 Mio
pseudo-aléatoire (zlib met ~15 ms à parcourir le segment), `pattern` placé **en
fin** de structure (zlib lit le début en quelques µs), écriture quasi continue
(aucun banc d'essai ne prouve qu'un détecteur de déchirure est *capable* de
détecter). Deux versions successives passaient dans les deux cas et ne testaient
rien.

---

## 5. Décisions prises

**Le `memset` de `cdsm_init` est légitime.** Cloud4t0r a fait un argument
accepté : si le nom de segment porte le port, un seul processus peut détenir un
couple (token, port) — le pré-vol le garantit. Un segment laissé par un `kill -9`
doit donc être remis à zéro. `O_EXCL` (P0-b) a été abandonné sur ce fondement.

**Mais la prémisse « ça se resynchronisera » ne tenait pas**, et
l'expérimentation l'a montré : un nœud relancé n'est **poussé** par personne,
donc personne ne peut lui rendre ses données. Le `memset` ne faisait que rendre
cette absence destructrice au lieu d'inoffensive. D'où le correctif (a) : fermer
la cause, pas le symptôme.

**Un test qui ne peut pas échapper ne teste rien.** Chaque scénario a donc été
rejoué contre une bibliothèque recompilée avec le correctif annulé. Deux tests
ont dû être réécrits parce qu'ils passaient systématiquement.

---

## 6. Suite — par ordre de priorité

1. **D-1** — binder le handshake sur l'IP locale, et/ou rejeter toute IP dont
   `getsockname()` résout sur l'IP locale. Le harnais ne le couvre pas : il
   faudrait un CIDR contenant des alias.
2. **D-5** — remplacer le sémaphore nommé par un `pthread_mutex` avec
   `PTHREAD_MUTEX_ROBUST` dans le segment. Supprime toute la classe des
   deadlocks sur crash. À traiter avec D-14 (ftruncate inconditionnel sur un
   segment existant).
3. **Collision d'epoch** — instrumenter l'agent pour forcer l'alignement et
   prouver la divergence. Le risque résiduel le plus sérieux.
4. **D-8, D-7** — vérifications systématiques, `localtime_r` ou mutex dans les logs.
5. **D-11** — permissions `0600` sur segments et logs, répertoire dédié, ne plus
   mettre le token en clair dans les noms de fichiers.
6. **Industrialisation** : `-Wall -Wextra -Werror` dans `configure.ac`,
   durcissement (`-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, `-fPIE`),
   `pkg-config`, CMake, brancher `tests/` dans le build autotools (pas encore de
   cible `TESTS`), CI. La CI (`.gitlab-ci.yml`) n'a qu'un job de compilation et
   son stage `test` est commenté.

---

## 7. Comment reprendre

```sh
cd /home/brunets/BUILD/CDSM/libcdsm
./autoregenere.sh && cd build && make      # 0 warning attendu
cd ../tests/unit && make                  # 11 PASS attendu
cd ../tests/netns && ./run_tests.sh       # 13 PASS / 0 FAIL attendu
```

Sous sanitizer :

```sh
S=/home/brunets/BUILD/CDSM/libcdsm
gcc -g -O1 -fsanitize=address,undefined -DHAVE_CONFIG_H -I$S/build \
    -I$S/include -I$S/src -o /tmp/cdsm_lab_asan \
    $S/src/{scanlan,logs,compress_mem,uncompress_mem,connect,jetons,\
refresh_dsm,refresh_shm,protocol,libcdsm,handshake,cdsm_crypto,peers}.c \
    $S/tests/netns/cdsm_lab.c -lcrypto -lz -lpthread
cd $S/tests/netns && CDSM_LAB_BIN=/tmp/cdsm_lab_asan ./run_tests.sh
```

Pour prouver qu'un test détecte son défaut :

```sh
cp -r src /tmp/avant/src        # revoquer le correctif dans la copie
gcc -O2 -fPIC -shared -o /tmp/avant/lib/libcdsm.so.1.0.0 ... -lcrypto -lz -lpthread
cd tests/netns && CDSM_LAB_LIBDIR=/tmp/avant/lib ./run_tests.sh
```

**Docs périmées du dépôt** : `ANALYSE_LIBCDSM.md` et `AUDIT_LIBCDSM.md` contiennent
des affirmations fausses sur le code actuel (AES-CBC alors que c'est GCM,
`LICENSE` manquant alors qu'il existe). Ne pas s'y fier sans relecture.

Rappel d'hygiène : distinguer dans les rapports ce qui est **vérifié par
exécution** de ce qui est **lu dans le code**. Plusieurs assertions de ces
sessions ont dû être corrigées après coup (D-6 « casse le processus en cours »,
une comparaison `version=40` traitée comme un entier, un `grep -c || echo 0`
qui produisait `"0\n0"`, un scénario qui passait sur des processus morts).
