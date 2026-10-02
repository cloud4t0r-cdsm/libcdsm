# libcdsm — contexte de session

**Écrit le 2026-10-02.** Document de reprise pour une session future.
État du travail, décisions prises, ce qui est vérifié, ce qui reste à faire.

Branche `main`, HEAD `1e30551` (« audit securite v1.0.0: 15/15 corrections »).
**Les modifications décrites ci-dessous ne sont pas commitées** — `git status`
les montre en `M` (modifiés) et `??` (nouveaux). Le commit est à faire.

---

## 1. Ce que fait la bibliothèque

Synchronisation d'un segment de mémoire partagée POSIX entre machines d'un LAN.

API publique : deux fonctions.

```c
cdsm_shm_info_t *cdsm_init(const char *token, const char *cidr, int port, size_t shm_size);
void cdsm_cleanup(cdsm_shm_info_t *inst);
```

L'application écrit directement dans `inst->shm_ptr` sous `inst->shm_sem`.

Mécanique : scan CIDR → handshake `SHA256(nonce||token)` sur `port+1` →
élection de l'IP minimale → détection de mutation par CRC32 toutes les 100 ms →
diffusion compressée (zlib) et chiffrée (AES-256-GCM) sur `port`, jeton signé
HMAC sur `port+2`. Ports `port`, `port+1`, `port+2`.

Points de conception reconnus comme bons : monotonie de l'epoch comme
mécanisme anti-régression, GCM avec nonce inline, `cdsm_flush_pending_init`
qui ne tient pas le mutex pendant les I/O réseau.

---

## 2. Analyse initiale — les défauts trouvés

Analyse conduite par lecture de code, `-Wall -Wextra`, exécution de test et
AddressSanitizer. Deux analyses écrites existent déjà dans le dépôt et sont
**périmées** : `ANALYSE_LIBCDSM.md` et `AUDIT_LIBCDSM.md` (le second accuse le
code d'AES-CBC alors qu'il est passé en GCM, et signale un `LICENSE` manquant
qui existe). Ne pas s'y fier sans relecture.

### Défauts encore ouverts

| # | Défaut | Fichier | Priorité |
|---|---|---|---|
| **D-3** | **Lecture déchirée de la SHM pendant le broadcast.** `broadcast_shm_to_cluster` compresse `shm_ptr` **sans `sem_wait`**, alors que `cdsm_flush_pending_init` copie correctement sous sémaphore. L'application écrit pendant que zlib lit. | `src/refresh_dsm.c:297` | 🔴 P0 |
| **D-4** | **`SIGPIPE` tue le processus.** `send()` sans `MSG_NOSIGNAL` dans `protocol.c`, alors que `release_jeton` le fait bien. Un pair qui ferme la connexion pendant l'envoi tue le producteur. | `src/protocol.c:14` | 🔴 P0 |
| **D-1** | **Un seul nœud se détecte lui-même 108 à 209 fois** sur un `/24` loopback (mesuré). Cause : le listener handshake bind sur `INADDR_ANY` alors que le listener de données bind sur l'IP locale. Toute machine ayant 2 IP dans le CIDR s'auto-enregistre comme pair, et se diffuse à elle-même. | `src/handshake.c:34` | 🔴 P0 |
| **D-5** | **Deadlock permanent si un processus meurt tenant le sémaphore.** `shm_sem` est un sémaphore POSIX nommé exposé à l'application. Un `kill -9` pendant une écriture le laisse verrouillé → les 3 threads internes bloqués à jamais. | `include/cdsm_shm.h`, `src/cdsm_test_shared.h` | 🔴 P0 |
| **D-8** | `pthread_create` (×5), `malloc`, `strdup` non vérifiés. | `src/libcdsm.c:239`, `src/scanlan.c`, `src/jetons.c` | 🟠 P1 |
| **D-7** | `localtime()` non thread-safe appelé par 6 threads. | `src/logs.c:50` | 🟠 P1 |
| **D-11** | `umask(0)` modifie l'umask du processus appelant ; segments et logs créés en `0666`, token écrit en clair dans les noms de fichiers. | `src/logs.c:30` | 🟠 P1 |
| **D-12** | Clé et IV dérivés du même hash : `IV = SHA256(nonce‖token)[0..11]` est un préfixe de la clé. Contre-vertable, mais pas critique (nonce aléatoire 128 bits). Correctif : HKDF avec deux labels. | `src/cdsm_crypto.c:16-29` | 🟡 P2 |
| **D-13** | **Le handshake est une oracle de brute-force hors-ligne.** Le serveur est sans état : l'attaquant choisit son nonce et teste ses dictionnaires à vitesse maximale, sans limite de débit ni facteur de travail. Le README propose « remplacer par HMAC » — **ça n'aide pas**, c'est aussi bruteforcable. Seul un KDF lent (Argon2/PBKDF2) ou mTLS aide. | `src/handshake.c` | 🟡 P2 |
| **D-14** | `shm_size` absent du header : deux nœuds avec des tailles différentes tronquent silencieusement au lieu de rejeter. Même oubli localement avec `ftruncate` inconditionnel. | `src/refresh_shm.c:169` | 🟡 P2 |

### Non résolu : le core dump non reproduit

Un `core dump` a été observé une fois sur un nœud lance seul. **Jamais reproduit**,
ni en relançant le même scénario, ni sous ASan sur 150 s cumulées. Aucun
`purge_ip` ne s'était déclenché. Le mécanisme le plus plausible reste la
désynchronisation `count`/`old_count` (destructeur D-2, corrigé depuis), mais
**c'est une hypothèse, pas un fait**. À re-investiguer si le phénomène revient.

### Risque résiduel le plus sérieux : collision d'epoch

Scénario : un nœud relancé démarre à `epoch=1`, `shm_initialized=0`. S'il écrit
localement avant tout push, il passe à `epoch=2` et `shm_initialized=1`. Si son
pair est précisément à `epoch=2`, le snapshot est **rejeté** :

```c
if (incoming_epoch > shm_epoch) { accept }
else if (incoming_epoch == shm_epoch && !shm_initialized) { accept }
// sinon -> ignoré
```

→ divergence **définitive**, sans blocage ni log d'erreur, les deux nœuds
tournant normalement avec un état faux. **Non couvert par le harnais** : il
faut garantir l'alignement exact d'epoch, ce qui demande de l'instrumentation.

---

## 3. Corrections appliquées

Toutes validées : `make` sans warning, harnais 11 PASS / 0 FAIL, ASan+UBSan
sans trace. **Non commitées.**

### a) Identité d'instance au handshake (le correctif de fond)

`src/handshake.c` (réécrit), `src/scanlan.c`, `include/cdsm_proto.h`,
`src/libcdsm.c`, `src/peers.c`.

Chaque `cdsm_init` génère 16 octets aléatoires (`cdsm_local_iid`, via
`cdsm_generate_nonce`). Ils sont échangés au handshake :

```
client -> serveur : [u32 version][16 nonce][16 iid_client]   36 o
serveur -> client : [32 SHA256(nonce||token)][16 iid_serveur] 48 o
```

Un pair qui redémarre garde son IP mais présente une nouvelle iid. Il est donc
ré-enfilé dans `pending_init` **même si aucun scan n'a observé son absence** —
c'est le cas d'un downtime plus court que l'intervalle de scan de 10 s, donc le
cas d'un `systemctl restart` ou d'un crash-loop.

`CDSM_PROTO_VERSION` passe de **1 à 2**. Deux nœuds de versions différentes se
rejettent mutuellement : **la montée de version doit être coordonnée sur tout
le cluster.** C'est la seule rupture de compatibilité.

### b) Table des pairs unifiée

`src/peers.c` (nouveau, 174 l.), `include/cdsm_peers.h` (nouveau, 57 l.).

Remplace les trois tableaux parallèles `open_ips` / `ip_infos` /
`cdsm_token_fail_counts` par un seul tableau structuré `cdsm_peer_t` :

```c
typedef struct {
    char     ip[16];
    unsigned char iid[CDSM_IID_SIZE];  /* 16 */
    int      fail_count;
    int      token_fail_count;
} cdsm_peer_t;
```

La comparaison d'iid se fait dans `cdsm_peers_replace_locked`, sous WRLOCK,
avant le remplacement. Les compteurs d'échec suivent le pair à travers les
`qsort`. Cela ferme **D-2** : le `old_count` fantôme qui causait un
`strcmp(ip, NULL)` n'existe plus.

### c) Noms de segment porteurs du port

`src/libcdsm.c` — `/cdsm_shm_<token>_<port>` et `/cdsm_sem_<token>_<port>`,
à l'init comme au cleanup. Aligne le code sur la définition du README
(identité d'un cluster = token + port).

Corrige **D-6** (un `cdsm_cleanup` supprimait les noms encore utilisés par un
pair local) et **D-6 bis** (le `memset` de `cdsm_init` effaçait l'état d'un
processus local vivant — mesuré : sentinelle `0xDEADBEEF` passant à zéro à la
milliseconde où le second processus s'initialisait).

Vérifié hors harnais : deux processus, même token, ports 9700 et 9800 → deux
segments distincts, sentinelle intacte 8 s. Même couple (token, port) → refusé
par le pré-vol.

### d) Filets de sécurité

- `CDSM_INIT_TIMEOUT_MS` (défaut 30 000) borne l'attente de `cdsm_init`. Un
  nœud orphelin rend la main au lieu de bloquer en silence sur une SHM vide.
  **Corrige D-9.**
- `read_exact` / `write_exact` factorisés dans le listener handshake, avec
  `SO_RCVTIMEO` à 2 s : un client qui se connecte puis se tait ne bloque plus la
  découverte.

### e) Nonce du handshake

`rand()` remplacé par `cdsm_generate_nonce` (RAND_bytes) dans `probe_ip`.
Corrige **D-10**.

---

## 4. Le harnais netns

`tests/netns/` — 3 fichiers, **exécutable sans root**.

```
cdsm_lab.c     agent de test pilotable (147 l.)
run_tests.sh   topologie + 5 scénarios + verdicts (371 l.)
README.md      conception, résultats, limites (137 l.)
```

### Utilisation

```sh
cd libcdsm/tests/netns
./run_tests.sh                    # tous les scénarios (~4 min)
./run_tests.sh S1 S3              # sélection
CDSM_LAB_KEEP=1 ./run_tests.sh    # conserve le workdir
```

Variables : `CDSM_LAB_PORT`, `CDSM_LAB_TOKEN`, `CDSM_LAB_DIR`, `CDSM_LAB_LIBDIR`,
`CDSM_LAB_BIN`, `CDSM_INIT_TIMEOUT_MS`.

### Deux décisions d'infrastructure non évidentes

**`/dev/shm` privé par nœud** (mount namespace + tmpfs). La SHM POSIX est
globale à la machine : sans isolation, les deux agents partageraient le segment
et la convergence passerait par la mémoire locale — le test ne prouverait rien
du réseau.

**Un seul netns par nœud.** Chaque netns ne contient que `lo` + sa veth, donc
`find_local_ip_in_network_cidr` est déterministe et **D-1 ne peut pas contaminer
la mesure**. C'est aussi pourquoi D-1 n'a pas été corrigé par ce harnais.

Topologie : `10.99.0.1/30` ↔ `10.99.0.2/30`, CIDR `10.99.0.0/30`.

### Trois contournements d'environnement

1. `ip netns add` échoue — `/run` n'est pas inscriptible dans un user ns.
2. Création de device impossible dans le netns hérité (`RTNETLINK: Operation not
   permitted`) : il appartient à l'user ns initial.
3. Les veth ne se créent que dans un netns détenu par l'user ns courant → le
   gestionnaire entre dans netns A *puis* crée la paire depuis cet endroit.

### Scénarios

| # | Vérifie | Avant correctif | Après |
|---|---|---|---|
| S1 | Convergence réseau de base | PASS | PASS |
| S2 | Pureté topologie (contrôle D-1) | PASS | PASS |
| S3 | `kill -9` + relance immédiate (< 10 s) | **FAIL** | PASS |
| S4 | Contrôle : `kill -9` + 22 s d'attente | PASS | PASS |
| S5 | Arrêt propre | PASS | PASS |

**11 PASS / 0 FAIL.** S3 vérifie le mécanisme (l'iid a bien changé et A a
ré-enfilé B), pas seulement le résultat — sinon il passerait aussi avec le
seul timeout.

Sous ASan+UBSan : 11 PASS, aucune trace.

---

## 5. Décisions prises et discussions

**Le `memset` de `cdsm_init` est légitime.** Cloud4t0r a fait un argument que
j'ai accepté : si le nom de segment porte le port, un seul processus peut
détenir un couple (token, port) — le pré-vol le garantit. Un segment laissé par
un `kill -9` doit donc être remis à zéro, et le cluster resynchronisera. J'avais
retiré `O_EXCL` du correctif sur ce fondement.

**Mais la prémisse « ça se resynchronisera » ne tenait pas**, et
l'expérimentation l'a montré : un nœud relancé n'est **poussé** par personne,
donc personne ne peut lui rendre ses données. Le `memset` ne faisait que rendre
cette absence destructrice au lieu d'inoffensive. D'où le correctif (a) : fermer
la cause, pas le symptôme. Et (d) en filet.

**P0-b (`O_EXCL`) a été abandonné.** Il ne servait qu'à empêcher la collision
multi-processus, que le port dans le nom rend déjà impossible.

**Option 2 (timeout) seule ne suffit pas.** Elle transforme une corruption
silencieuse en échec franc, mais ne fait pas converger. Gardée comme filet.

---

## 6. Suite — par ordre de priorité

1. **D-3 et D-4** — quelques lignes chacun, indépendants, testables
   séparément. `D-3` : copier la SHM sous sémaphore avant `broadcast_shm_to_cluster`
   (le modèle existe déjà dans `cdsm_flush_pending_init`). `D-4` : `MSG_NOSIGNAL`
   dans `protocol.c`.
2. **D-1** — binder le handshake sur l'IP locale, et/ou rejeter toute IP dont
   `getsockname()` résout sur l'IP locale. Le harnais ne le couvre pas encore :
   il faudrait un CIDR contenant des alias.
3. **D-5** — remplacer le sémaphore nommé par un `pthread_mutex` avec
   `PTHREAD_MUTEX_ROBUST` dans le segment. Supprime toute la classe des
   deadlocks sur crash.
4. **Collision d'epoch** — instrumenter l'agent pour forcer l'alignement et
   prouver la divergence. Le risque résiduel le plus sérieux.
5. **Industrialisation** : `-Wall -Wextra -Werror` dans `configure.ac`, durcissement
   (`-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, `-fPIE`), `pkg-config`,
   tests unitaires, CI. La CI existe (`.gitlab-ci.yml`) mais n'a qu'un job de
   compilation, et le stage `test` est commented out.

---

## 7. Comment reprendre

```sh
cd /home/brunets/BUILD/CDSM/libcdsm
./autoregenere.sh && cd build && make      # 0 warning attendu
cd ../tests/netns && ./run_tests.sh        # 11 PASS / 0 FAIL attendu
```

Pour compiler sous sanitizer :

```sh
gcc -g -O1 -fsanitize=address,undefined -DHAVE_CONFIG_H \
    -Ibuild -Iinclude -Isrc -o /tmp/cdsm_lab_asan \
    src/{scanlan,logs,compress_mem,uncompress_mem,connect,jetons,\
refresh_dsm,refresh_shm,protocol,libcdsm,handshake,cdsm_crypto,peers}.c \
    tests/netns/cdsm_lab.c -lcrypto -lz -lpthread
CDSM_LAB_BIN=/tmp/cdsm_lab_asan ./run_tests.sh
```

**À faire en premier dans la session suivante** : commiter le travail en cours
(il n'est pas versionné), ou au minimum `git stash`-protéger avant toute
exploration. Ne pas commiter `build/` ni `configure~` / `config.h.in~`.

Rappel d'hygiène : distinguer dans les rapports ce qui est **vérifié par
exécution** de ce qui est **lu dans le code**. Deux assertions de cette session
ont dû être corrigées après coup (D-6 « casse le processus en cours », et une
comparaison `version=40` traitée comme un entier).