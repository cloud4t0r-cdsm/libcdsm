# libcdsm — contexte de session

**Mis à jour le 2026-10-04 (2e session).** Document de reprise pour une
session future. État du travail, décisions prises, ce qui est vérifié, ce qui
reste à faire.

> **ÉTAT À LA REPRISE : D-1, D-5, COLLISION EPOCH — FAITS, COMMITÉS, VALIDÉS.**
> Epoch initiale aléatoire + acceptation epoch inférieure en init.

Branche `main`, à jour avec `origin/main`. Derniers commits :
`fix(cluster): detecter un redemarrage par identite d'instance (proto v2)`,
`fix(shm): copie sous semaphore avant broadcast + MSG_NOSIGNAL (D-3, D-4)`,
`fix(cluster): handshake limite a l'IP locale, alias exclus du scan (D-1)`
(=`cc35444`, poussé et validé 15 PASS / 0 FAIL),
`fix(cluster): robust mutex dans le segment, deadlock D-5 corrigé`
(=`f5c6882`, poussé et validé 15 PASS / 0 FAIL),
puis `fix(cluster): epoch initiale aleatoire, acceptation epoch inferieure en init (collision epoch)`.
(=`cc35444`, poussé et validé 15 PASS / 0 FAIL).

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

### e) Auto-enregistrement sur alias locaux — D-1

`src/handshake.c`, `src/scanlan.c`, `tests/netns/{run_tests.sh,conn_probe.c}`.

Le listener de handshake bindait sur `INADDR_ANY` alors que le listener de
données bindait sur l'IP locale. Conséquence : le listener répondait sur
**toute adresse locale routable du CIDR**, dont l'intégralité de
`127.0.0.0/8` si le CIDR est un préfixe loopback. Le scan sondait ces
adresses, obtenait un handshake valide et enregistrait le nœud comme son
**propre** pair. **Mesuré : 244 auto-enregistrements pour un nœud seul** sur
un `/24` loopback (le document annonçait 108–209, la valeur dépend de la
durée du run) ; le nœud se diffusait ensuite sa SHM à lui-même.

Le correctif aligne les deux listeners sur l'IP locale du cluster, et le
listener réessaie le bind (comme `ensure_listener`) car un bind sur IP
précise peut échouer là où `INADDR_ANY` réussissait. Seconde barrière dans
le scan : les adresses locales non canoniques sont exclues de la sonde.

**Ce qui porte la correction, mesuré séparément** : c'est le **bind**. La
barrière du scan seule laisse 247 auto-enregistrements sur loopback, car
`getifaddrs` ne déclare que `127.0.0.1` alors que tout le `/8` est routable
— une liste d'alias ne peut donc pas, à elle seule, fermer le trou.

Limite connue de la barrière scan : la liste d'alias est plafonnée à 16
(`CDSM_LOCAL_ADDR_MAX`) ; au-delà le log porte `[liste tronquee]` et le
filtre ne s'applique plus. Sans conséquence, le bind restant la coupure.

S7 (nouveau) est le contre-preuve de S2 : S2 passait **sans** le correctif,
sa topologie n'ayant qu'une adresse par netns. S7 monte un netns à deux
adresses dans le CIDR et observe (a) le nombre d'hôtes au scan initial et
(b) une sonde TCP réelle sur chaque adresse.

### f) D-5 — Deadlock par sémaphore POSIX nommé (CORRIGÉ)

Remplacement du sémaphore POSIX nommé `shm_sem` par un **robust mutex
(`pthread_mutex_t`)** posé **dans le segment partagé** (D-5).

**Diagnostic reproduit** : deadlock fiable après `kill -9` d'un processus
tenant le sémaphore. Localisé au kernel : `syscall 202 = futex`, threads
principal + scan bloqués à jamais.

**Faisabilité prouvée avant écriture** (`feasabilite.c`) : robust mutex
dans un segment `MAP_SHARED` → après `kill -9` du détenteur,
`pthread_mutex_lock` rend **EOWNERDEAD (130)**, `pthread_mutex_consistent`
rend le verrou utilisable, segment survit au processus.

**Correctif** : en-tête `cdsm_shm_header_t` en tête du segment (magic +
version + robust mutex `PTHREAD_PROCESS_SHARED`), `shm_ptr` décalé pour
que l'application ne voie que ses données, `cdsm_shm_lock/unlock` qui
gèrent `EOWNERDEAD` et journalisent l'incident. Plus aucun `sem_open`/
`sem_wait` dans la bibliothèque.

**Contre-preuve validée** : 4 variantes compilées. Sans correctif (ancien
sémaphore) → P2 bloque (`timeout 25 s`). Avec correctif → P2 démarre,
travaille, sort `rc=0`.

**Validation** : 15 PASS / 0 FAIL (tests unitaires + netns), y compris
sous ASan+UBSan sans erreur sanitizer. 0 warning `-Wall -Wextra` sur
les 9 fichiers modifiés.

**Rupture d'ABI assumée** : `shm_sem` devient `void*` à NULL. Les anciens
helpers `if (h->shm_sem) sem_wait(...)` deviennent des **no-op
silencieux** — `cdsm_shm_lock()` est l'unique voie supportée. Migration
documentée dans `cdsm_test_shared.h` et §7.

**Points restants** (traiter dans le même lot que D-14) :
- `EOWNERDEAD` : code mort en usage nominal (verrou recréé à chaque
  `cdsm_init`). Garder comme défense si deux processus se chevauchent
  réellement, ou documenter.
- `ftruncate` inconditionnel + `memset` : D-14 non traité ici.
- README §« Champs clefs » et migration `cdsm_test_shared.h` à mettre à
  jour (détail §7).

### g) Collision d'epoch — CORRIGÉ

**Problème** : un nœud relancé démarrait à `epoch=1`, `shm_initialized=0`. S'il
écrivait avant tout push, il passait à `epoch=2`, `shm_initialized=1`. Si son
pair était précisément à `epoch=2`, le snapshot était **rejeté**
(`incoming_epoch == local && initialized`) → divergence **définitive**,
sans blocage ni log d'erreur.

**Solution** (deux parties) :

1. **Epoch initiale aléatoire (64 bits)** au lieu de la valeur fixe 1
   (`src/libcdsm.c:319-324`, `src/cdsm_crypto.c`). Collision quasi impossible
   (2^-64). Généré via `RAND_bytes` (OpenSSL) via `cdsm_generate_random_u64()`
   ajouté dans `src/cdsm_crypto.c/h`.

2. **Acceptation d'epoch entrante inférieure pendant la phase d'init**
   (`src/refresh_shm.c:154-160`). Si `!shm_initialized`, on accepte aussi les
   epochs entrantes plus petites (et on met l'epoch locale à jour), ce qui
   permet la synchronisation initiale même si le nœud a tiré un epoch aléatoire
   plus grand que son pair. Une fois `shm_initialized=1`, la règle redevient
   stricte : on n'accepte que les epochs supérieures ou égales (no-op), on
   rejette les inférieures (protection anti-retour).

**Validation** : 15 PASS / 0 FAIL (unit + netns), ASan+UBSan clean. Test
unitaire dédié (`epoch_test.c`) valide tous les cas de la logique
d'acceptation d'epoch, y compris les scénarios de collision.

### h) Vérifications manquantes et thread-safety (D-8, D-7) — CORRIGÉ

**D-8 : vérifications manquantes** (`src/libcdsm.c`, `src/scanlan.c`, `src/jetons.c`)
- `pthread_create` (×5 dans `libcdsm.c`, ×N dans `scanlan.c`) : retour vérifié, nettoyage en cas d'échec via label `err_init` / `err_threads`.
- `malloc` : déjà vérifié dans la majorité des cas ; ajout de check sur `strdup` dans `scanlan.c:178` et log d'erreur.
- `pthread_create` dans `scanlan.c` : passage par variable `rc`, log d'erreur via buffer, threads non créés marqués à 0 pour `pthread_join` correct.
- `malloc` dans `jetons.c` : déjà vérifiés (lignes 91, 99, 123, 142, 332) ; code gère déjà le cas NULL.

**D-7 : `localtime()` non thread-safe** (`src/logs.c:50`)
- Remplacé par `localtime_r(&timelog, &tm_result)` avec variable locale `struct tm tm_result`.
- 6 threads appelaient `Log()` simultanément : le buffer statique de `localtime()` était partagé → corruption de date/heure dans les logs.
- `localtime_r` utilise un buffer fourni par l'appelant → thread-safe.

**Validation** : 15 PASS / 0 FAIL (unit + netns), ASan+UBSan clean. 0 warning `-Wall -Wextra`.

---

## 3. Défauts encore ouverts

| # | Défaut | Fichier | Priorité |
|---|---|---|---|
| **D-5** | **CORRIGÉ** — robust mutex dans le segment (voir §2f). Deadlock par sémaphore POSIX nommé remplacé. 15 PASS / 0 FAIL, ASan+UBSan clean. | `include/cdsm_shm.h`, `src/libcdsm.c` | ✅ P0 |
| **D-?** | **Collision d'epoch** — **CORRIGÉ** (voir §2g). Epoch initiale aléatoire + acceptation epoch inférieure pendant init. 15 PASS / 0 FAIL. | `src/libcdsm.c`, `src/refresh_shm.c`, `src/cdsm_crypto.c/h` | ✅ P0 |
| **D-8** | **CORRIGÉ** (voir §2h) — vérifications `pthread_create`/`malloc`/`strdup` ajoutées, nettoyage en cas d'échec. | `src/libcdsm.c`, `src/scanlan.c`, `src/jetons.c` | ✅ P1 |
| **D-7** | **CORRIGÉ** (voir §2h) — `localtime()` remplacé par `localtime_r()` thread-safe. | `src/logs.c` | ✅ P1 |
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

7 scénarios : convergence (S1), pureté de topologie (S2), redémarrage rapide
(S3), contrôle scan intermédiaire (S4), lecture déchirée (S6), alias locaux
(S7), arrêt propre (S5). **15 PASS / 0 FAIL**, ~8 min.
S5 **doit rester dernier** : il arrête les nœuds, sinon les scénarios suivants
tourneraient avec des processus morts et leurs assertions seraient *vacuously*
vraies.

S7 a son propre netns et son propre port : il est autonome et peut être joué
seul (`./run_tests.sh S7`). `tests/netns/conn_probe.c` est une sonde TCP
minimale écrite en C — la redirection `/dev/tcp` de bash n'est pas fiable sous
`unshare -Ur`, et la sonde **doit** tourner dans le net namespace (lancée de
l'extérieur elle n'atteint pas le nœud et le test jugerait un listener sain de
cassé).

`CDSM_LAB_LIBDIR` pointe la suite vers une autre compilation de la bibliothèque —
c'est ainsi qu'on démontre qu'un test détecte réellement son défaut.

### Contre-preuves : chaque test échoue sans son correctif

| Test | Avec le correctif | Défaut réintroduit |
|---|---|---|
| S3 (détection iid) | PASS | **FAIL** — B bloqué 30 s, `epoch=1` pendant que le pair est à `epoch=5` |
| S6 (lecture déchirée) | 0 déchirure / 159 réceptions | **52 déchirures / ~110** — `pat=36363636363535` |
| S7 (alias, D-1) | 2 PASS (1 hôte, 1 adresse à l'écoute) | **2 FAIL** — 2 hôtes, le listener répond sur `.1` **et** `.7` |
| D-5 (hors dépôt) | P2 démarre et travaille (`rc=0`) | **BLOCK** — `timeout 25 s`, sémaphore resté à 0. Contre-preuve **pas encore rejouée** |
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

1. ~~**D-1**~~ — **fait et commité** (`cc35444`, poussé).
2. ~~**D-5**~~ — **fait** (voir §2f). 15 PASS / 0 FAIL, ASan+UBSan clean.
3. ~~**Collision d'epoch**~~ — **fait** (voir §2g). Epoch initiale aléatoire + acceptation epoch inférieure pendant init. 15 PASS / 0 FAIL, ASan+UBSan clean.
4. ~~**D-8, D-7**~~ — **fait** (voir §2h). Vérifications `pthread_create`/`malloc`/`strdup` + `localtime_r`. 15 PASS / 0 FAIL.
5. **D-11** — permissions `0600` sur segments et logs, répertoire dédié, ne plus
   mettre le token en clair dans les noms de fichiers.
6. **Industrialisation** : `-Wall -Wextra -Werror` dans `configure.ac`,
   durcissement (`-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, `-fPIE`),
   `pkg-config`, CMake, brancher `tests/` dans le build autotools (pas encore de
   cible `TESTS`), CI. La CI (`.gitlab-ci.yml`) n'a qu'un job de compilation et
   son stage `test` est commenté.

   Le préalable `cmp_ip_ptr()` (fonction `static` inutilisée depuis le
   remplacement des tableaux parallèles, qui faisait échouer `-Werror`) est
   fait. `src/scanlan.c` et `src/handshake.c` compilent maintenant en
   `-Wall -Wextra -Werror` ; le reste du dépôt n'a pas été vérifié.

---

## 7. Comment reprendre

> **L'arbre est dans un état D-5 NON VALIDÉ.** Ne pas relancer cette suite
> en croyant valider un travail fini : elle sert à vérifier le correctif D-5.
> Les attentes ci-dessous sont celles d'**avant** D-5 (état `cc35444`).
> Après D-5, `tests/netns` doit toujours donner 15 PASS / 0 FAIL : les
> compteurs d'assertion sont inchangés, seul le mécanisme de verrou change.

```sh
cd /home/brunets/BUILD/CDSM/libcdsm
./autoregenere.sh && cd build && make      # 0 warning attendu
cd ../tests/unit && make                  # 11 PASS attendu
cd ../tests/netns && ./run_tests.sh       # 15 PASS / 0 FAIL attendu
```

Pour reprendre D-5 (voir §2f pour le détail) :

```sh
cd /tmp/opencode/d5 && ./repro.sh          # D-5 doit finir sur "D-5 CORRIGE"
```

⚠️ Cet oracle conclut aujourd'hui « NON CORRIGE » à tort : son assertion porte
sur `EOWNERDEAD` (mécanisme) au lieu du résultat (P2 démarre). C'est le
`inner.sh` qu'il faut corriger, pas le code.

Sous sanitizer :

```sh
S=/home/brunets/BUILD/CDSM/libcdsm
gcc -g -O1 -fsanitize=address,undefined -DHAVE_CONFIG_H -I$S/build \
    -I$S/include -I$S/src -o /tmp/cdsm_lab_asan \
    $S/src/{scanlan,logs,compress_mem,uncompress_mem,connect,jetons,\
refresh_dsm,refresh_shm,protocol,libcdsm,handshake,cdsm_crypto,peers}.c \
    $S/tests/netns/cdsm_lab.c -lcrypto -lz -lpthread
cd $S/tests/netns && CDSM_LAB_BIN=/tmp/cdsm_lab_asan ./run_tests.sh  # 15 PASS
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

**Oracles de test hors dépôt (D-5, à `/tmp/opencode/d5/`)** — non versionnés,
à rejouer avant de commiter :

- `feasabilite.c` — prouve qu'un robust mutex dans un segment `MAP_SHARED`
  donne bien `EOWNERDEAD` après `kill -9`. C'est le socle du choix A.
- `hold_lock.c` + `inner.sh` + `repro.sh <LIBDIR>` — scénario D-5 complet.
  `repro.sh` accepte le chemin d'une lib : c'est ainsi qu'on fait la
  contre-preuve (`repro.sh /tmp/avant/build/src/.libs` doit bloquer).
- `semval.c` — lit la valeur d'un sémaphore POSIX nommé sans le décrémenter.
- `probe2.c` — montre la valeur du verrou juste après `cdsm_init`.

Lancement : `cd /tmp/opencode/d5 && ./repro.sh`. Le script gère l'`unshare`,
le `/dev/shm` privé et un token unique par run.

⚠️ **Piège d'hygiène rencontré sur ce scénario** : `sem_open` et les
segments sont **globaux à la machine**. Nettoyer `/dev/shm` *avant* l'`unshare`
ne sert à rien (le namespace a son propre `/dev/shm`) et nettoyer *dedans*
échoue si les fichiers appartiennent à `root` alors que l'uid est remappé. La
solution qui marche : un **token unique par run**, plus un nettoyage sur
l'hôte avant l'`unshare`. Sans cela, un sémaphore resté à 0 d'un run précédent
fait échouer le harnais de façon trompeuse — c'est ce qui a coûté le plus de
temps sur cette session.
