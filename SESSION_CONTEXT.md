# libcdsm — contexte de session

**Mis à jour le 2026-12-30 (état F-1 : M0–M4 livrés, cbash v1.0.3, libcdsm v1.0.3).**
Document de reprise pour une session future. État du travail, décisions prises,
ce qui est vérifié, ce qui reste à faire.

> **État courant F-1 (2026-12-15)** : le dépôt séparé `cdsm/cbash` livre M0–M4.
> Le projet ne propose que le shell `cbash` (bash 5.3.15 patché) : chargement
> automatique de `sharedvars.so`, `declare -C`, sync automatique
> (prompt/scripts/`-c`), tombes distantes retirées localement. `shared_sync`,
> `shared_get`, le helper bash standard `cbash.bash` et `check_builtin` ont été
> supprimés. Commandes restantes : `shared_export`, `shared_unset`,
> `shared_status`, `shared_list`, `shared_reset --yes`. RPM génériques
> `libcdsm-1.0.3-1.x86_64.rpm` et `cbash-1.0.3-1.x86_64.rpm` (sans `.fcXX`) ;
> `check-m4` 31 assertions couvertes côté cbash (25 assertions dans la version
> M4 initiale), `SUBSCRIBE`/`NOTIFY` et GC TTL des tombes livrés en 1.0.1.
> Voir le bloc « Décision interface cbash » en fin de §8 ; les entrées
> historiques ci-dessus (M0/M1/M2, `shared_sync`, `fc44`) documentent les étapes
> antérieures.

> **ÉTAT À LA REPRISE : D-1, D-5, COLLISION EPOCH, D-8/D-7, D-11,
> INDUSTRIALISATION, CI, UAF RÉÉLECTION, ROBUSTESSE, S3, D-14, D-12,
> D-13 A+E + LIMITE DE DÉBIT + **PROTO V6** (arbre de clés, handshake
> ECDHE-PSK, snapshots par session) + **PROTO V7** (Argon2id) + **HARNAIS
> LOOPBACK** (netns en CI sans privilège), R-1 à R-35, ASan/TSan,
> INSTALL/PKG-CONFIG — FAITS, COMMITÉS, VALIDÉS.**
> Baseline courante : build `-Werror` **0 warning** ; `make check`
> **20 PASS / 0 FAIL** ; **ASan 20/0** ; **TSan 20/0 sans rapport** ; netns
> **25 PASS / 0 FAIL** (netns et loopback) ; couverture **81,3 %**. Relecture handshake v7 : HS-1,
> HS-3, HS-4 et HS-5 corrigés ; HS-2 documenté comme résidu assumé (§2ad).
> **F-1 M1 fait** : hook de merge `cdsm_set_merge_fn` dans `libcdsm` (§2ae),
> agent cbash relié au transport, convergence LWW multi-nœuds testée.
> **F-1 M2 cœur fait** : barrière de reprise agent/`max_seen`, SIGKILL,
> valeurs binaires, builtins étendus (§2af).
> (Rejouée le 2026-12-11 : ASan 3× d'affilée 9/0 ; boucle ASan S1+S3
> **3 runs / 0 rapport** ; CI ASan/TSan/install rejouée depuis un clone frais
> simulé — les trois scripts RC=0.)
> **Pipeline 275 enfin observé (2026-12-11)** : runner réparé par Cloud4t0r,
> `build-job` et `install-check-job` **success** ; quatre jobs de test rouges
> (unit, netns, ASan, TSan). Causes exactes et correctifs : §2y.
> **Pipeline 276 (`2f09468`) : VERT**, 6/6 jobs `success` ; netns en **SKIP**
> explicite (seccomp du runner refuse les user namespaces), donc 25 scénarios
> netns validés en local seulement.
> **Les correctifs du 2026-11-27 sont regroupés ci-dessous** : §2t (inet_ntoa,
> borne de trame, doc CRC) et P0/P1 R-1 à R-9 (§2u) ont été commités dans
> `d8c4fef` ; les P2 R-10 à R-23 (§2v) dans `f5670c9` ; les quick wins
> R-24 à R-28 (§2w) dans `5464f59` ; R-29/R-30 dans `4250ba8` ; l'UAF S3.1
> (R-14) et sa boucle ASan dans `98ec262`.
> **Lot 2026-12-11** : CI GitLab étendue (jobs ASan/TSan/install), scripts
> `ci/`, et les six rapports TSan fermés (trois courses internes en atomiques
> C11, plus deux lectures de harnais) — §2x, findings R-31 à R-34.

> ⚠️ **Proto à v7** (D-12 en v3, D-13 en v4, AAD GCM en v5, arbre de clés +
> ECDHE-PSK en v6, Argon2id en v7) : la montée doit être coordonnée sur tout le
> cluster — deux nœuds de versions différentes se rejettent au handshake (log
> explicite). **OpenSSL ≥ 3.2 requis** (X25519 et Argon2id). Conception v6 :
> `DESIGN_PROTO_V6.md`.
>
> **Heap-UAF S3.1 : ÉLUCIDÉ (R-14).** Reproduit sous ASan sur `d8c4fef` :
> `strcmp(min_ip, ...)` dans `update_ips` après `WRUNLOCK`, table libérée par
> `cdsm_peers_replace_locked`. Correctif R-14 (copie sous verrou) : 33 runs
> ASan S1+S3 propres. Voir §3 et `tests/netns/run_asan_loop.sh`.
>
> **Reprise convenue : D-13 est clos (v6 + Argon2id v7, §2aa/§2ab). Restent
> mTLS/identité par nœud et la relecture du handshake maison comme fermetures
> ultérieures. Prochaine grande fonctionnalité : F-1 (bash à variables
> cluster), avec ses trois gaps architecturaux (§8).**
>
> **Fil ouvert non élucidé : un heap-UAF ASan intermittent dans S3.1, observé
> une fois sur trois au run de la session D-13 (§3, « core dump non reproduit »).**
>
> **Cap projet fixé le 2026-10-06 : intégration dans un clone de bash à
> variables cluster (§8, F-1). Ça reclasse D-13 en priorité de sécurité
> sérieuse et fait de F-1 la prochaine grande fonctionnalité de la lib.**

Branche `main`, à jour avec `origin/main`. Derniers commits (ordre chronologique) :

| Commit | Contenu |
|---|---|
| `cc35444` | D-1 : handshake limité à l'IP locale, alias exclus du scan |
| `f5c6882` | D-5 : robust mutex dans le segment |
| `62e7dbb` | Collision d'epoch : epoch initiale aléatoire + acceptation epoch inférieure en init |
| `9d8a366` | D-8/D-7 : vérifications pthread_create/malloc/strdup + localtime_r |
| `762a052` | D-11 : permissions 0600, token hors des noms de fichiers (hash SHA256) |
| `133363a` | Industrialisation : hardening flags, pkg-config, tests dans autotools, CI `test` (le message mentionne « CMake » : aucun CMake ajouté, message imprécis) |
| `d6dfdbd` | CI netns compatible dnf/apt/apk |
| `f87ab93` | Cible `make clean-build` (racine) |
| `b23159c` | `make install` installe les headers dans `$(includedir)/cdsm/` |
| `56e15be` | CI : jobs de test autonomes + `TESTS` (make check exécute enfin les tests) |
| `7df0f38` | UAF réélection : copie de l'IP minimale sous verrou + oracle `test_peers_race` |
| `f6c6263` | Robustesse : timeout listener jeton, CIDR NULL, nettoyage err_init + 3 oracles |
| `c689a6c` | Hygiène : parasites hors git, macros AX vendorees, install nettoyé |
| `f25bcfa` | S3 : le harnais greppait un nom de log en clair (cassé par D-11) — baseline 15/0 restaurée |
| `63687f7` | D-14 : rejet des snapshots de taille SHM différente + scénario S8 — baseline 18/0 |
| `9406455` | D-12 : dérivation HKDF-SHA256 deux labels, proto bumpé à v3 |
| `3187e9a` | D-13 A+E : PBKDF2 au démarrage, le token n'est plus jamais le matériau de vérification, proto v4 |
| `d8c4fef` | P0/P1 de la revue : R-1 à R-9 (cleanup, listeners, réélection, epoch, port, shm_size…) |
| `f5670c9` | P2 de la revue : R-10 à R-23 (écho, LE explicite, nom de segment, CIDR strict, logs…) |
| `5464f59` | Quick wins : R-24 à R-28 (tri IP, AAD/v5, backoff, compteurs) |
| `4250ba8` | Fuzzing + netns : R-29/R-30 (S9 client muet, S10 mort du détenteur, écho R-10) |
| `98ec262` | UAF S3.1 : cause R-14, harnais S3.1 corrigé, boucle ASan |
| `5f4d1d4` | CI réelle : jobs ASan/TSan/install, scripts `ci/`, atomiques TSan R-31 à R-34 |
| `b71ce70` | D-13 limite de débit : quota handshake par IP source, oracle `test_handshake_ratelimit` |
| `1e01263` | **Proto v6** : arbre de clés HKDF, handshake ECDHE-PSK X25519, snapshots chiffrés par session, oracles `test_keys` / `test_sessions` |
| `33f2921` | **Proto v7** : étirement Argon2id (64 MiB, t=3, p=1), sel KDF v2, KATs rebasés |
| `89f22e7` | Harnais loopback (netns sans privilège), pré-vol sur l'IP locale, pas de session avec soi-même, `ci/netns.sh` sans SKIP |
| `561e27c` | Relecture handshake v7 : HS-1 deadline absolue + concurrence (`poll`, 16 emplacements), HS-3 `EINTR` client, oracle `test_handshake_slow` |
| `9edb6c1` | Relecture handshake v7 : HS-4 `OPENSSL_cleanse` dans HKDF/HMAC, HS-5 commentaires/logs Argon2id ; HS-2 documenté résidu assumé |
| `d8ef744` | F-1 M1 : hook de merge `cdsm_set_merge_fn` dans `libcdsm`, fusion sous verrou SHM, gestion epoch/CRC |

---

## 1. Ce que fait la bibliothèque

Synchronisation d'un segment de mémoire partagée POSIX entre machines d'un LAN.

API publique : deux fonctions.

```c
cdsm_shm_info_t *cdsm_init(const char *token, const char *cidr, int port, size_t shm_size);
void cdsm_cleanup(cdsm_shm_info_t *inst);
```

L'application écrit directement dans `inst->shm_ptr`, sous `cdsm_shm_lock(inst)`
/ `cdsm_shm_unlock(inst)` — l'unique voie supportée depuis la v2 (le sémaphore
nommé `shm_sem` est déprécié et vaut NULL, voir §2f).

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

> **Depuis v4 (D-13, §2r)** : le matériau de la réponse n'est plus le token
> mais le **secret étiré** — `SHA256(nonce‖secret)`. La trame ne change pas.
> Le commentaire de `include/cdsm_proto.h` (bloc « Handshake de découverte »)
> décrit encore `SHA256(nonce||token)` : **commentaire périmé, à corriger**, le
> code (`cdsm_hash_nonce_secret`) est bon.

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

`/cdsm_shm_<empreinte-du-secret>_<port>` (R-12 : le token n'y figure plus).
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

### i) D-11 — permissions et token dans les noms — CORRIGÉ (`762a052`)

`shm_open` 0666 → 0600 ; `umask(0)` retiré (il modifiait l'umask du processus
appelant) ; fichier de verrou des logs en 0600 ; le token n'apparaît plus en
clair dans les noms de fichiers de log/verrou — remplacé par un hash SHA256
déterministe (nonce fixe `"cdsmlog"`), donc `libcdsmlog_<hash>.log`.

> **Depuis v4 (D-13)** : ce hash porte sur le **secret étiré**, plus sur le
> token brut — le nom de log était un échantillon vérifiable hors-ligne du
> token. Le hash valant `"unknown"` tant que `cdsm_init` n'a pas étiré le
> secret, les logs d'erreur de validation (`token` NULL/vide/trop long, CIDR
> NULL/vide, CIDR invalide) atterrissent dans `libcdsmlog_unknown.log` : c'est
> voulu, et le glob `libcdsmlog_*.log` du harnais le couvre (§2o).

### j) Industrialisation — FAITE (`133363a`, `d6dfdbd`, `f87ab93`, `b23159c`)

- `configure.ac` : `-Wall -Wextra -Werror`, `-fstack-protector-strong`,
  `-D_FORTIFY_SOURCE=2`, `-fPIE/-pie` via `AX_CHECK_COMPILE_FLAG` (macros
  vendorees dans `m4/`, voir §2n).
- `libcdsm.pc` (pkg-config) installé dans `$(libdir)/pkgconfig`.
- `tests/` branché dans autotools : `tests/{unit,netns}/Makefile.am`.
  `make check` lance `test_protocol` (variable `TESTS`, ajoutée en `56e15be` —
  sans elle la suite était verte sans rien exécuter). Les tests netns ne sont
  PAS dans `make check` (exigent les user namespaces) ; `all-local` copie
  `run_tests.sh`, `cdsm_lab.c`, `conn_probe.c` dans le dossier de build.
- `make install` : libs **statique + dynamique** (libtool les construit déjà
  toutes les deux), headers dans `$(includedir)/cdsm/` (`cdsmincludedir`),
  `cdsm_view`/`cdsm_node` dans `$(bindir)`, `sample` en `noinst` (hygiène).
- CI GitLab : `build-job` automatique sur main ; `unit-test-job` =
  `autoregenere.sh` + `make check` ; `netns-test-job` = dépendances (dnf/apt/apk)
  + build + `run_tests.sh` depuis `build/tests/netns`. Chaque job est autonome
  (clone frais). **Le pipeline réel n'a pas encore été observé vert** — les
  séquences ont été rejouées localement.
- Cibles : `make clean`/`distclean`/`maintainer-clean` depuis `build/`,
  `make clean-build` depuis la racine (supprime `build/`).

### k) UAF de la réélection — CORRIGÉ (`7df0f38`)

`cdsm_maybe_trigger_reelection()` (jetons.c) lisait `min_ip = cdsm_peers[0].ip`
sous rdlock puis le relisait **après** le unlock pour le copier. Le thread de
scan (`cdsm_peers_replace_locked` → `free(cdsm_peers)`) peut libérer la table
entre les deux. **Reproduit sous ASan** : heap-use-after-free (lecture
jetons.c vs free peers.c). Correctif : copie dans le bloc rdlock.
Oracle versionné : `tests/unit/test_peers_race.c` (fatal sous ASan, silencieux
sinon). **Candidat sérieux** au core dump jamais reproduit et au S3 instable —
pas prouvé comme étant la cause (le S3 porte sur la détection iid, chemin
différent).

### l) Robustesse : listener jeton, CIDR NULL, err_init — CORRIGÉ (`f6c6263`)

Trois défauts, chacun avec son oracle dans `tests/unit` :

1. **Listener jeton gelé** (jetons.c) : sans timeout de lecture, une connexion
   ouverte qui n'envoie rien bloque le `read()` du thread unique → circulation
   du jeton stoppée pour tout le cluster (DoS trivial). Corrigé : `SO_RCVTIMEO`
   2 s + reprise `EINTR`. Oracle : `test_token_listener`.
2. **CIDR NULL → SEGV** (`cdsm_init`) : passait dans `strncpy(dst, NULL)`.
   Corrigé : refus explicite. Oracle : `test_init_args`.
3. **`err_init` de `cdsm_init`** : double `close(shm_fd)` ; `pthread_cancel`
   sur des `pthread_t` non initialisés (SEGV réel, reproduit) → corrigé par
   `calloc` ; `pthread_mutexattr` jamais détruit (condition inverse) ; test
   `lock.__data.__owner` (interne glibc) → destroy inconditionnel.
   Oracle : `test_init_fail_threads` (interposition de `close()` ; l'échec de
   `pthread_create` est désormais forcé par interposition, l'ancien
   `RLIMIT_NPROC` n'étant pas appliqué sous root — voir §2y).

### m) CI et `make check` réparés (`56e15be`)

Voir §2j. Le CI pointait une cible `make test` supprimée à la bascule
autotools, et `make check` ne lançait rien (`TESTS` absent). Les deux sont
corrigés et vérifiés localement.

### n) Hygiène (`c689a6c`)

Artefacts sortis de git (`install-sh~`, `libcdsmlog_TOKENTEST.err`,
`src/.deps/*.Po`, `src/Makefile.in` détracké) ; `.gitignore` réécrit
(`*~`, `*.swp`, `*.err`, `.deps/` ; le motif global `*.m4` supprimé) ;
macros `m4/ax_check_*.m4` **vendorees** — sans elles un clone dont l'image
n'a pas autoconf-archive ne peut pas `autoreconf` ; hack `install-data-local:
install-data-recursive` supprimé (vérifié inutile : il faisait installer les
sous-répertoires deux fois ; le vrai correctif était `cdsmincludedir`).

### o) S3 « intermittent » — fausse piste, corrigé (`f25bcfa`)

**Symptôme** : S3 échouait sur « A n'a pas re-enfile B » depuis la session
D-11, tenu pour pré-existant et intermittent.

**Vraie cause** : le harnais assertait sur
`$WORK/A/libcdsmlog_$TOKEN.log` — or depuis D-11 le fichier s'appelle
`libcdsmlog_<sha256>.log`. Le grep ne trouvait jamais le fichier : échec
**déterministe de l'assertion**, alors que le mécanisme iid fonctionnait
(parole trouvée dans le log hashé : « Pair à initialiser : 10.99.0.2 », et
B recevait bien l'état de A). La « vérification par git stash » de la
session précédente était fausse : le stash laissait D-11 en place des deux
côtés, donc le défaut était présent dans les deux arbres testés.

**Correctif** : grep sur le glob `libcdsmlog_*.log` (déjà utilisé partout
ailleurs dans le harnais) pour l'assertion iid et le filet TIMEOUT ; au
passage `exec $fd<>&-` → `exec $fd<&-` (syntaxe bash invalide qui crachait
une erreur à chaque relance de nœud).

**Leçon d'hygiène** : un grep dont le fichier cible n'existe pas échoue comme
un grep dont le motif est absent — `2>/dev/null` rend les deux silencieusement
identiques. Les assertions de harnais doivent cibler des fichiers dont
l'existence est garantie (glob) ou vérifier cette existence.

**Validation** : S1+S3 8 PASS/0 FAIL ×3 ; suite complète **15 PASS / 0 FAIL**.

### p) D-14 — tailles SHM différentes : rejet explicite, plus de troncature silencieuse (`63687f7`)

**Le danger** : deux nœuds dont la taille SHM diffère (déploiement hétérogène,
upgrade partiel) « convergaient » silencieusement vers un état faux :
`update_shm` copiait `min(taille_émetteur, taille_locale)` — troncature si
l'émetteur est plus grand, padding zéro sinon. Les layouts applicatifs
divergeaient sans bruit ni log, l'epoch était acceptée, tout le monde se
croyait synchronisé.

**Correctif (côté fil)** : `orig_size` (la taille SHM de l'émetteur, déjà
présente dans l'en-tête de transport) est comparée à `shm_size` local **avant**
l'acceptation de l'epoch et le déchiffrement. Désaccord = rejet journalisé en
LOG_ERR (« taille SHM incompatible »). La taille ne fait pas partie de la
frame chiffrée à rejeter silencieusement : c'est une erreur de déploiement,
elle doit se voir.

**Correctif (côté local)** : `ftruncate` seulement si la taille change (plus de
syscall inutile sur le segment en place) ; le redimensionnement est tracé ; le
champ `data_size` de l'en-tête (posé en D-5, jamais lu jusqu'ici) est enfin
vérifié — changement de taille utile entre deux démarrages = ligne au log. Le
`memset` de remise à zéro reste légitime (décision §5 : le pré-vol des ports
garantit qu'aucun processus vivant ne détient le couple token/port).

**Oracle** : scénario **S8** du harnais — B relancé avec un segment de 64
octets de plus ; A doit tracer le rejet et ne rien appliquer. Le lab accepte
un argument `shm_extra` ; B borne son timeout d'init (il ne recevra jamais de
snapshot compatible, c'est le comportement attendu).

**Contre-épreuve** : sans le correctif fil, S8 = **2 FAIL** et l'état de B est
appliqué à A — la troncature silencieuse est démontrée, pas supposée.

**Validation** : S1+S8 7/0 avec correctif, 5/2 sans ; suite complète
**18 PASS / 0 FAIL** ; `make check` 5/0 ; lab ASan+UBSan sans erreur.

### q) D-12 — clé et IV indépendants via HKDF-SHA256, proto v3 (`9406455`)

**Le défaut** : `cdsm_derive_iv` renvoyait `SHA256(nonce‖token)[0..11]` —
l'IV GCM était **littéralement le préfixe de la clé AES**. Deux matériaux
tirés du même hash ne sont pas indépendants ; c'est une faute de design
cryptographique classique (KDF en un seul bloc pour deux usages).

**Correctif** : HKDF-SHA256 (RFC 5869) en implémentation minimale sur la
primitive `HMAC()` one-shot d'OpenSSL (déjà utilisée, compatible 1.1 et 3,
aucune dépendance nouvelle) :

- Extract : `PRK = HMAC-SHA256(sel=nonce, IKM=token)`
- Expand  : `cle = HMAC(PRK, "cdsm-key-v3" ‖ 0x01)` (32 o)
- Expand  : `IV  = HMAC(PRK, "cdsm-iv-v3"  ‖ 0x01)` (12 o)

**Rupture de compat assumée** : `CDSM_PROTO_VERSION` 2 → 3. Un cluster mixé
v2/v3 se rejette **au handshake** (log explicite, mécanisme posé en v2) — pas
de déchiffrement raté silencieux. Montée à coordonner sur tous les nœuds.
Le handshake et le nom des logs (`cdsm_hash_nonce_secret`, nommée
`cdsm_sha256_nonce_token` à l'époque de D-12) ne changent pas : D-12 est
strictement limité aux matériaux GCM. Le HMAC des messages jeton
utilise le token brut, inchangé.

> **Deux phrases de ce paragraphe sont caduques depuis v4 (D-13, §2r)** : le
> handshake **et** le HMAC des jetons ont changé de matériau (le secret étiré),
> seul le **format** des trames est resté. Les **labels HKDF sont restés
> `cdsm-key-v3` / `cdsm-iv-v3`** en v4 — ce qui a bougé, c'est l'IKM (le secret
> au lieu du token). Les vecteurs à réponse connue D-12 ont donc été **rebasés
> sur l'IKM secret**, pas sur de nouveaux labels.

**Oracle** : `test_protocol` — propriété « IV ≠ préfixe(cle) », **vecteurs à
réponse connue** HKDF (cle et IV) qui figent le KDF exact, aller-retour GCM
avec les matériaux dérivés.

**Contre-épreuve** : sans le correctif crypto, 3 FAIL dont « IV distinct du
préfixe de la clé » — le défaut est démontré.

**Validation** : `make check` 5/0 (test_protocol 18 assertions) ; netns
18/0 (fil bout en bout en v3 + HKDF) ; lab ASan+UBSan propre ; build 0 warning.

**Leçon d'outillage** : `make | grep | head -N` peut **tuer make en plein build
par SIGPIPE** (head ferme le pipe) et laisser une lib périmée silencieusement —
les tests tournent alors contre l'ancien code. Filtrer avec `grep` seul, ou
vérifier le `rc` de make.

### r) D-13 A+E — le token n'est plus jamais le matériau de vérification (`3187e9a`)

**Le défaut** : le token (souvent un mot de passe humain) était **vérifié** par
des primitives rapides sur quatre canaux — la réponse `SHA256(nonce‖token)` du
handshake à n'importe quel nonce, le tag GCM des frames de données, le HMAC des
jetons, et le hash du nom de fichier de log. Un seul échantillon capturé
(passivement, ou en se connectant au `port+1`) donnait une oracle de
brute-force **hors-ligne** à un SHA-256 par candidat : un dictionnaire tombait
en quelques secondes sur un GPU. Le README proposait « remplacer par HMAC » —
ça n'aide pas, c'est aussi bruteforcable.

**A — étirement au démarrage** : `cdsm_init` calcule **une fois**

```
secret = PBKDF2-HMAC-SHA256(token, sel, 600000)      # 32 o
sel    = "cdsm-kdf-salt:v1:" + CIDR normalise + ":" + port
```

`sel` est identique sur tous les nœuds (bits hôte masqués par
`cdsm_normalize_cidr` : `10.0.0.1/24` et `10.0.0.0/24` donnent le même sel),
propre à chaque cluster. Tout ce qui prouve ou dérive le token passe désormais
par ce secret : handshake (`cdsm_hash_nonce_secret`), clé/IV HKDF (l'IKM), HMAC
des jetons, noms de logs. L'oracle en ligne ne vérifie plus qu'un matériau de
256 bits ; l'attaque dictionnaire doit refaire le PBKDF2 **par candidat**.

**Placement au `cdsm_init`, obligatoire** : le scan sonde chaque IP du CIDR, un
KDF lent *par handshake* casserait la découverte. Coût ~0,4 s au démarrage
(commentaire `libcdsm.c:214`), zéro par handshake. Le placement est aussi une
contrainte d'ordre : `cdsm_secret` est une globale lue par tous les threads,
donc étirée **après** les validations (le sel doit être valide) et **avant** le
premier `Log()` de la voie normale (le nom du fichier en dérive) et avant toute
création de thread. `cdsm_cleanup` le purge (`OPENSSL_cleanse`).

**E — `cdsm_token_is_weak`** : warning `LOG_WARN` au init quand le token
ressemble à un mot de passe humain (`longueur < 16`, ou `< 24` avec moins de 3
classes de caractères). Le PBKDF2 ralentit, il ne rend pas « faible » sûr —
le log recommande `openssl rand -hex 32`.

**Rupture assumée** : `CDSM_PROTO_VERSION` 3 → 4. Cluster mixé = rejet au
handshake (log explicite).

**Effet de bord à connaître (vérifié dans le code, pas encore documenté
ailleurs)** : le sel lie cryptographiquement le **triple** (token, réseau,
port). Deux nœuds de même token mais de **masque différent** (`/24` vs `/25`)
tirent des secrets différents et se rejettent au handshake. L'adresse hôte est
neutralisée par la normalisation, le masque non. À ne pas confondre avec
l'identité de **co-location**, inchangée : le nom du segment reste
`/cdsm_shm_<token>_<port>` et le pré-vol porte sur le couple (token, port).
Autrement dit la SHM locale se partage toujours sur le couple, mais
l'appartenance au cluster réseau se vérifie sur le triple.

**Oracle** : 12 assertions D-13 dans `test_protocol` (KAT du secret — épingle
PBKDF2, itérations et sel —, normalisation `10.0.0.1/24 == 10.0.0.0/24`, sel
sensible au réseau/port/token, rejet des CIDR invalides, heuristique
d'entropie). Les vecteurs D-12 ont été rebasés sur l'IKM secret.
`test_protocol` passe de 18 à **30 assertions**.

**Contre-épreuves** (consignées au message de commit, **pas rejouées** depuis) :
itérations 600000 → 1 = 3 FAIL (KAT secret + clé + IV) ; sel calculé sur le CIDR
brut = 2 FAIL (normalisation + rejet CIDR invalide).

**Validation** : rejouée le 2026-10-08 sur `3187e9a` — `make check` **5/0**
(`test_protocol : protocole v4`, 30 PASS / 0 FAIL), netns **18/0**, build
`-Werror` 0 warning. Le message de commit ajoute : lab ASan+UBSan 18/0 ×3, et
**un crash ASan intermittent (heap-UAF, S3.1) observé une fois sur trois** —
voir §3.

**Ce que ça ne ferme pas** (lu dans le code, à arbitrer avant de coder) :

- le serveur handshake reste **sans état** cryptographiquement : il répond à
  tout nonce. La **limite de débit** par IP source est désormais conçue et
  implémentée (§2z) ; elle remplace la borne accidentelle que constituait le
  timeout de 2 s de la boucle `accept`.
- **aucun secret transitoire** : clé et IV dérivent d'un secret statique avec
  nonce inline, sans ratchet → pas de forward secrecy. Un secret compromis
  rétroagit sur tout le trafic capturé.
- **un seul secret pour quatre usages.** La séparation de domaine ne repose sur
  un label HKDF que pour clé/IV. La preuve handshake et le nom de log partagent
  la **même primitive** `SHA256(nonce‖secret)`, distingués seulement par la
  taille du nonce (16 vs 8 octets) — séparation de domaine faible.
- `sel` est **public** : quiconque observe le réseau et le port le recalcule.
  Il sépare les clusters, il ne protège rien.
- reste : KDF à mémoire dure (Argon2id) et/ou mTLS pour une vraie fermeture.

---

### s) 8a/8b/8c — verrou SHM à ses 4 points d'appel, copies possédées, listener jeton local

Trois restes de la review de septembre (item 8 du catalogue), traités ensemble
car ils touchent le même triangle : qui tient le verrou, qui possède la mémoire,
sur quelle adresse on écoute. Pas de changement sur le fil → protocole **v4**.

**8a — `cdsm_shm_lock()` ignorait son code retour aux 4 points d'appel.**
`cdsm_shm_lock()` rend `-1` sur `!h || !h->shm_mtx`, sur échec de
`pthread_mutex_consistent`, sur `ENOTRECOVERABLE` (le détenteur est mort en
tenant le verrou) et sur tout autre code non nul. Comme le retour était jeté, les quatre
copies dans le segment partaient **sans protection** précisément dans les cas
où le verrou dit « je ne protège plus rien » — et une image déchirée diffusée au
cluster est exactement ce que D-3 prétendait empêcher. Corrigé par point d'appel,
avec la réaction dictée par le rôle de chacun :

- `jetons.c` (`cdsm_flush_pending_init`) : pas de copie sans verrou. `obuf`
  reste `NULL` et le chemin « frame indisponible » remet les cibles en file —
  le snapshot partira au prochain tour. Ce snapshot sert d'**état de référence**
  aux pairs, il n'a pas le droit d'être approximatif.
- `refresh_dsm.c` (CRC) : `verrou_ok` garde la main sur `changed`. Sans verrou
  on ne calcule aucun CRC, donc on ne diffuse rien ce tour.
- `refresh_dsm.c` (copie avant broadcast) : la diffusion est **ignorée** et
  `previous_crc` n'avance pas — sinon la mutation passerait pour « déjà
  diffusée » et ne partirait jamais. Le tour suivant la reverra.
- `refresh_shm.c` (copie du snapshot entrant) : le snapshot est reçu mais
  **NON appliqué**.

**Résidu assumé (le seul des trois)** : dans `refresh_shm.c`, l'epoch est déjà
adoptée dans le bloc `accept`, **avant** la copie. Sur échec du verrou, ce nœud
annonce donc une epoch dont il n'a pas le contenu. Ne pas la remettre en
arrière est délibéré — un rollback rouvrirait la porte aux snapshots plus
anciens ; le prochain snapshot (epoch supérieure) repartira de l'émetteur.

**8b — `cdsm_init` mémorisait les pointeurs `token`/`cidr` de l'appelant.**
Les 5 threads (scan, handshake, récepteur SHM, diffusion, listener jeton)
lisent ces deux globales pendant toute la vie de l'instance : l'appelant qui
libérait ou recyclait son buffer après le retour laissait un dangling pointer.
La bibliothèque **possède désormais ses propres copies** (`strdup` à l'init,
libérées au cleanup, `cdsm_init` refusé si l'allocation échoue).

Piège rencontré en lisant les tests, pas à l'exécution : `test_peers_race.c`
et `test_token_listener.c` affectent des **littéraux** aux globales sans passer
par `cdsm_init`. Un `free(token)` inconditionnel au cleanup aurait donc appelé
`free()` sur de la mémoire d'autrui. D'où deux pointeurs de propriété séparés
(`cdsm_token_owned` / `cdsm_cidr_owned`) et un détachement conditionné par
`if (token == cdsm_token_owned)`.

**8c — le listener jeton bindait `INADDR_ANY`.** Dernier des trois listeners à
le faire : le data (`ensure_listener`) et le handshake (`open_handshake_listener`,
D-1) bindent l'IP locale du cluster et réessaient. L'HMAC protège le contenu,
mais sur un CIDR loopback le `port+2` répondait sur toutes les alias. Extraite
dans `open_token_listener()` avec le même comportement que ses deux frères
(IP locale + boucle de reprise interruptible). Deux garde-fous lus dans le code
avant d'écrire : `find_local_ip_in_network_cidr()` ne teste pas `NULL` et
partirait en `strncpy(dst, NULL)` — SEGV — d'où le test `cidr ? … : NULL` (le
test unitaire n'avait pas de `cidr` et aurait crashé).

**Oracle** : **8c seulement**. S7 (`sc_alias_self`) sondait déjà le `port+1`
pour D-1 ; la sonde est généralisée en `probe_single_bind <libellé> <port>` et
appliquée au `port+2`. Contre-preuve : en rejouant le bind `INADDR_ANY`, S7 rend
exactement **1 FAIL** — `[port+2 (jeton)] repond sur les DEUX adresses locales`
— le `port+1` restant vert. L'oracle discriminate donc bien, et sur la seule
chose qu'il est censé garder.

**8a et 8b n'ont aucun oracle runtime** : correction par lecture de code, pas
par test. Rien dans le harnais ne déclenche `ENOTRECOVERABLE`, et rien ne libère
la chaîne de l'appelant après `cdsm_init`. À industrialiser si on veut une
vraie contre-preuve (verrou volontairement rendu impossible ; `strdup` d'un
buffer qu'on libère ensuite).

**Validation** : `make -j4` sous `-Werror` → 0 warning. `make check` **5/0**.
Lab netns avec S7 enrichi (3 sondes) : les deux sondes de bind passent
(`port+1` et `port+2` ne répondent que sur `10.98.0.1`).

**Découverte au passage — S8 est instable, et il l'était avant ce correctif.**
`A n'a trace aucun rejet de taille` revient environ une fois sur trois. Mesuré
en rejouant S1+S8 en série : **8 OK / 4 KO** sur l'arbre corrigé, **2 OK / 2 KO**
sur HEAD extrait via `git archive` et rebâti à part. La fonction S8 est
**identique** entre les deux arbres (diff vide) et le chemin de rejet D-14
(`refresh_shm.c:159`) est **amont** des modifications de 8a — la seule variable
était le code de la bibliothèque, et le taux ne bouge pas.

Cause : **la fenêtre d'observation est fixe, l'événement non.** Le rejet arrive
chez A après un délai que rien ne borne — poll CRC de `update_dsm` (100 ms),
puis `wait_for_jeton()` (dépend de l'anneau, pas de timeout), puis les
`retry_count` de `cdsm_flush_pending_init()`. Le test, lui, fait `sleep 3` puis
`grep`. Sur le run conservé qui passait, le rejet tombait ~1 s après l'écriture.
*(Précision après relecture : ce n'est **pas** le `CDSM_INIT_TIMEOUT_MS=12000`
de B qui mange la fenêtre — la boucle qui attend les deux « ready » (borne 45 s)
l'absorbe en amont, la fenêtre de 3 s ne s'ouvrant qu'une fois les deux nœuds
prêts. B attend bien ses 12 s, car `is_min` fait sortir A de l'attente
d'initialisation immédiatement et que B, lui, ne recevra jamais de snapshot
compatible.)*

Aggravant, et c'est le vrai défaut de structure : quand la fenêtre est trop
courte, la **troisième** assertion de S8 (« A n'a pas appliqué l'état de B »)
passe **par absence** — rien n'est arrivé, donc rien n'a été appliqué. Le
scénario ne dégrade pas en échec, il dégrade en « rien ne s'est passé et deux
contrôles sont verts parce que rien ne s'est passé ».

### S8 durci — fenêtre bornée par l'événement, plus par `sleep 3`

Traité dans la foulée (harnais seul, aucun changement de bibliothèque).

`wait_for` ne sait attendre qu'**un** fichier, or le nom des logs est un
`sha256` du token (`logs.c:44`) : deux aides ajoutées à côté de lui —
`count_glob` (compte sur le glob) et `wait_for_glob` (attend une occurrence
**nouvelle**, ligne de base en paramètre). La ligne de base n'est pas du décor :
le fichier étant nommé par hash du token, il est **réutilisé entre relances** du
même nœud dans un même `WORK`, et S8 relance A et B — une recherche de simple
présence aurait pu se valider sur une ligne laissée par un scénario précédent.
C'est l'idiome de S6 (`before=$(count_in …)`) transposé au glob.

S8 appelle maintenant `wait_for_glob "$WORK/A" 'taille SHM incompatible' 20
"$base_rejet"`, et la vérification « A n'a pas appliqué » n'est **plus évaluée
que si le rejet a été observé** : c'est ce qui ferme la fenêtre du vrai défaut.

**Oracle : 6 rejeux de S1+S8 → 6 OK / 0 KO** (contre ~2/3 avant), et suite
netns complète **19 PASS / 0 FAIL**. *(Le total de contrôles passe de 18 à 19 :
le +1 vient de la troisième sonde de bind ajoutée à S7 dans le travail 8c, pas
de S8, qui émet toujours 3 contrôles.)*

**Contre-preuve** (le test doit encore tomber si la protection disparaît) : le
garde D-14 de `refresh_shm.c:150` est rendu conditionnel à
`getenv("CDSM_D14_OFF")` — contrôle runtime, pas `&& 0`, que `-Wlogical-op`
refuserait sous `-Werror`. Même binaire, deux bras :

* `CDSM_D14_OFF=1` → **FAIL** `A n'a tracé aucun rejet de taille` ;
* garde actif → **PASS** sur les trois contrôles.

Le garde temporaire a été retiré, `refresh_shm.c` restauré à l'identique
(0 occurrence de `CDSM_D14_OFF`), rebâti sous `-Werror` (0 warning) et
`make check` revérifié **5/0**.

### t) Trois correctifs hors catalogue (2026-11-27, non commités)

Trois défauts trouvés à la relecture du code, sans rapport avec le catalogue
D-* restant. Aucun changement de protocole à cette étape (v4 ; §2w passe à v5 avec l'AAD).

**1. `inet_ntoa` non réentrante — `src/scanlan.c`.**
`find_local_ip_in_network_cidr()` formatait l'IP avec `inet_ntoa()`, qui rend un
buffer statique partagé et n'est pas garantie réentrante par POSIX. La fonction
est appelée par plusieurs threads (scan, diffusion, init). Remplacé par
`inet_ntop()` dans un buffer local, puis `strdup`.

*Oracle* : `tests/unit/test_scan_local.c` — résultat canonique sur
`127.0.0.0/8`, refus propre des CIDR invalides, et volet concurrent sur **deux
CIDR locaux différents**. La glibc locale ne reproduit pas la course (buffer
probablement TLS, fenêtre trop étroite), donc le test **interpose** une
`inet_ntoa()` non réentrante connue (buffer statique + `sched_yield`) et est
linké `-rdynamic` pour que la bibliothèque la résolve. *Contre-preuve* : en
remettant `inet_ntoa`, les résultats se croisent (`127.0.0.1` ↔ IP de l'autre
interface) → **1 FAIL**. Honnêteté : sans l'interposition, l'oracle ne
discrimine pas sur glibc ; c'est une garantie de portabilité, pas une course
reproduite in situ.

**2. Borne de trame incohérente — `src/protocol.c`, `include/cdsm_proto.h`.**
`cdsm_recv_block()` rejetait tout `payload_len > 64 Mio`, alors que
`CDSM_MAX_PLAIN_SIZE` vaut 256 Mio : une SHM incompressible au-delà de ~64 Mio
était compressée/chiffrée/envoyée sans erreur puis **rejetée à la réception**.
La borne est désormais dérivée du pire cas émissible :
`CDSM_MAX_FRAME_SIZE = compressBound(CDSM_MAX_PLAIN_SIZE) + tag GCM + header
crypto (32 o)`. `cdsm_recv_block_max()` expose la borne pour les tests ;
`cdsm_recv_block()` l'appelle avec `CDSM_MAX_FRAME_SIZE`. `cdsm_proto.h` inclut
explicitement `cdsm_crypto.h`/`cdsm_peers.h` (il ne compilait que par ordre
d'inclusion).

*Oracle* : `test_protocol` — 5 assertions (borne > 64 Mio, borne ≥ pire cas,
rejet d'un payload au-delà de `max_len`, acceptation à la borne, et
**contre-preuve de production** : `cdsm_recv_block` ne rejette pas un en-tête à
65 Mio ; l'ancien plafond rendait `EINVAL`). *Contre-preuve* : remettre 64 Mio
dans `cdsm_recv_block()` → **1 FAIL**. Coût : une allocation transitoire de
65 Mio, aucune écriture réseau.

**3. Doc CRC périmée — `README.md`.**
Le troubleshooting affirmait que le CRC32 de trame n'était « pas vérifié à la
réception (seulement journalisé) ». Faux : `cdsm_recv_block()` le recalcule et
rejette en `EBADMSG`. Corrigé au troubleshooting, dans le pipeline de réception,
le pseudo-code de parsing et le glossaire : CRC = intégrité contre la
corruption, le tag GCM reste l'authentification. Au passage, le quick start
annonçait 18 assertions netns → **19**. Pas de test runtime (doc seule).

**Validation (rejouée le 2026-11-27)** : build `-Werror` **0 warning**,
`make check` **6 PASS / 0 FAIL** (`test_protocol` 35/0, `test_scan_local` 6
contrôles / 0 FAIL), netns **19 PASS / 0 FAIL**. Limites : le test de trame
alloue 65 Mio ; le volet concurrence de `test_scan_local` est `SKIP` si la
machine n'a qu'une interface IPv4 (pas de second CIDR distinct).

### u) P0/P1 de la revue du 2026-11-27 (R-1 à R-9)

Traitement des findings consignés dans la table R-* ci-dessous. Aucun
changement de protocole (v4). Les R-10 à R-23 restent ouverts (P2).

**R-1 — `cdsm_cleanup` laissait `cdsm_current_instance` pendante.**
`src/libcdsm.c`. La globale est remise à `NULL` avant `free(shm_info)` ; le
cleanup remet aussi `has_jeton`, `cdsm_last_token_sent/recv` à zéro pour
qu'une instance suivante ne ré-élise pas sur un timestamp périmé.
*Oracle* : `tests/unit/test_cleanup_global.c` — init loopback /24, cleanup,
`cdsm_get_epoch()` doit rendre 0, `cdsm_enqueue_pending_init()` doit être
inoffensif, puis un second init/cleanup complet. *Contre-preuve* : sans la
remise à `NULL`, `cdsm_get_epoch()` rend l'epoch de la mémoire libérée →
**2 FAIL**.

**R-2 — listener de snapshots sans timeout et allocation non bornée.**
`src/refresh_shm.c`. `SO_RCVTIMEO` = 5 s (inactivité, pas durée totale) sur le
socket accepté ; la taille max lue est dérivée de la SHM locale
(`header crypto + compressBound(shm_size) + tag + 64 Kio de marge D-14`) via
`cdsm_recv_block_max()`. *Oracle* : scénario **S9** — un client muet se
connecte au listener de données, B écrit, A doit quand même recevoir le
snapshot après le timeout. *Contre-preuve* : timeout retiré → S9 échoue
(A bloqué).

**R-3 — jeton bloqué à vie.**
`src/jetons.c`. `wait_passive_for_token()` rappelle
`elect_initial_token_holder()` toutes les secondes : un nœud promu IP minimale
(mort du détenteur, purge au scan) reprend le jeton au lieu d'attendre
indéfiniment. `release_jeton()` ne rend plus la main en gardant le jeton quand
`find_local_index()` échoue : il propose le jeton à **tous** les pairs
(`next = -1`), et ne le conserve que si aucun ne répond.
*Oracle* : `tests/unit/test_token_liveness.c` — table {10.0.0.0, 127.0.0.1},
un thread retire 10.0.0.0 après 300 ms, `wait_for_jeton()` doit élire
127.0.0.1. *Contre-preuve* : sans la ré-évaluation, `alarm(5)` tue le test
(**RC 142**). Oracle réseau : scénario **S10** — A est figé (SIGSTOP) alors
que B attend le jeton ; après purge de A au scan, B doit reprendre le jeton
(`token=1`). *Contre-preuve* : ré-évaluation retirée → **2 FAIL**.

**R-4 — course sur l'epoch au moment du broadcast.**
`src/refresh_dsm.c`. `broadcast_shm_to_cluster()` prend l'epoch en paramètre ;
`update_dsm` la capture **sous le même verrou** que l'incrément. Plus de
lecture de `inst->shm_epoch` hors verrou, donc plus de frame étiquetée avec
l'epoch d'un snapshot distant. *Oracle* : aucun (course étroite) ; relecture.

**R-5 — rejets silencieux.**
`src/refresh_shm.c`, `src/protocol.c`. Journalisation de : échec de réception
(`strerror(errno)`), paquet trop court, corps incohérent, corps < tag GCM,
snapshot ignoré pour epoch obsolète (INFO). `recv_all()` renseigne
`ECONNRESET` sur EOF, sinon l'appelant journalisait un errno périmé (`0`).
*Oracle* : `test_protocol` vérifie `ECONNRESET` sur EOF ; S8 continue de
vérifier le log D-14. **Pas d'oracle** pour chaque nouveau message.

**R-6 — un scan vide purgeait toute la table.**
`src/peers.c`, `src/scanlan.c`. `cdsm_peers_prune_after_scan()` ignore
`n_seen == 0` (scan transitoire) ; le scan non vide garde la purge normale.
*Oracle* : `tests/unit/test_peers_scan.c`. *Contre-preuve* : sans le garde,
le scan vide purge les deux pairs → **2 FAIL**.

**R-7/R-8 — port et `shm_size` non validés.**
`src/libcdsm.c`. Refus avant PBKDF2 si `port ∉ [1, 65533]`, `shm_size == 0`
ou `shm_size > CDSM_MAX_PLAIN_SIZE`. *Oracle* : `test_init_args` (6 nouveaux
refus : ports 0, négatif, 65534, 65535 ; taille 0 ; taille > 256 Mio).

**R-9 — `token_fail_count` mort.**
`src/peers.c`, `src/jetons.c`, `include/cdsm_common.h`. Le compteur est
retourné par `cdsm_peers_record_token_failure()` et journalisé
(« N échecs consécutifs ») sur échec de connexion/envoi ; l'extern mort
`cdsm_token_fail_counts` est supprimé. *Oracle* : aucun (chemin réseau).

**Validation (rejouée le 2026-11-27)** : build `-Werror` **0 warning** ;
`make check` **9 PASS / 0 FAIL** ; netns **19 PASS / 0 FAIL** (S1-S8, S8
toujours vert malgré la borne d'allocation). Contre-preuves ci-dessus pour
R-1, R-3 et R-6 ; R-2/R-4/R-5/R-9 n'ont pas d'oracle dédié.

### v) P2 de la revue du 2026-11-27 (R-10 à R-23)

Tous les findings P2 sont traités. Aucun changement de **format** de trame
(le header crypto était déjà LE sur les machines LE) ; le protocole reste v4 à cette étape (§2w passe à v5 avec l'AAD).

**R-10 — écho de broadcast.** `src/refresh_dsm.c`, `src/refresh_shm.c`,
`include/cdsm_shm.h`. `update_shm` mémorise le CRC de l'état appliqué
(`remote_crc` + `remote_crc_valid`, sous `inst->lock`). `update_dsm` compare
le CRC courant à cette valeur **au début du tour** et **au moment de la copie
avant diffusion** : un état reçu n'incrémente plus l'epoch et n'est plus
rediffusé. La seconde vérification couvre un snapshot appliqué pendant
`wait_for_jeton()`. *Oracle* : **S6** interroge les compteurs de B (`t`) et
exige `echo > 0` ; sans le correctif, chaque snapshot reçu serait re-diffusé
et `echo=0`. *Contre-preuve* : suppression de la détection d'écho → S6 échoue.

**R-11 — endianness du header.** `include/cdsm_proto.h`,
`src/refresh_dsm.c`, `src/refresh_shm.c`, `src/jetons.c`. Helpers
`cdsm_put/get_le32/64` et remplacement des `memcpy` natifs. Le **payload SHM**
reste la disposition mémoire de l'application : endianness et layout doivent
être identiques sur tous les nœuds (documenté). *Oracle* : `test_protocol`
vecteurs LE (8 assertions).

**R-12 — token dans `/dev/shm`.** `src/cdsm_crypto.c` (`cdsm_secret_fingerprint`),
`src/libcdsm.c`. Le nom du segment est `/cdsm_shm_<empreinte-du-secret>_<port>`,
pas `/cdsm_shm_<token>_<port>`. L'empreinte est un SHA-256 du secret étiré :
pas d'oracle rapide. **Migration** : les segments créés par une version
antérieure ne sont plus reconnus ni supprimés par `cdsm_cleanup` — ils restent
dans `/dev/shm` jusqu'à suppression manuelle ou reboot. *Oracle* :
`test_cleanup_global` glob `/dev/shm/cdsm_shm_*_<port>` et vérifie l'absence
du token. *Contre-preuve* : nom token réintroduit → **2 FAIL**.

**R-13 — CIDR strict.** `src/cdsm_crypto.c` (`cdsm_parse_prefix`),
`src/scanlan.c`. `atoi` remplacé par `strtol` + `endptr`, premier caractère
chiffre obligatoire, plage 0..32. *Oracle* : `test_protocol` (7 assertions) et
`test_scan_local`. *Contre-preuve* : retour à `atoi` → **6 FAIL**.

**R-14 — pointeurs hors verrou.** `src/peers.c` : `cdsm_peer_min_ip()` copie
dans un buffer `__thread`. `src/scanlan.c` : `min_copy` capturée sous WRLOCK.
*Oracle* : `test_peers_scan` lit le pointeur **après** `cdsm_peers_free()`.
*Contre-preuve* : ancienne implémentation → **heap-use-after-free ASan**
(`update_ips`/`strcmp`, run 14/15 sur `d8c4fef`, voir §3).

**R-15 — OOM `strdup`.** `src/peers.c` vérifie `strdup` avant d'ajouter à
`needs` ; `src/scanlan.c` saute les entrées NULL. Pas d'oracle (OOM).

**R-16 — logs.** `src/logs.c` : mutex de threads (le `lockf` est par
processus), `O_NOFOLLOW|O_CLOEXEC` sur le verrou `/tmp`, repli si
`localtime_r` rend NULL, rotation 10 Mio vers `.1`. Pas d'oracle.

**R-17 — erreurs de décompression.** `src/uncompress_mem.c` : `perror`
remplacé par `Log(LOG_ERR, ...)`. Pas d'oracle.

**R-18 — échec d'init.** `src/libcdsm.c` : validations avant copie, libération
des copies sur tous les chemins d'échec, second `cdsm_init` refusé tant que
l'instance vit, rwlock initialisé une seule fois (`cdsm_rwlock_live`).
*Oracle* : `test_cleanup_global` (init invalide puis retry, second init
refusé). *Contre-preuve* : garde retiré → **3 FAIL**.

**R-19/R-20/R-21/R-23.** `ensure_listener` zéroïse `sockaddr_in` et vérifie
`fcntl` ; `cdsm_cleanup(NULL)` ne construit plus de nom ; `SOCK_CLOEXEC` /
`O_CLOEXEC` / `FD_CLOEXEC` sur sockets, `shm_open`, verrou de log, `accept` et
`fopen` ; `sample.c` verrouille ses accès. Pas d'oracle runtime.

**Validation (rejouée le 2026-11-27)** : build `-Werror` **0 warning** ;
`make check` **9 PASS / 0 FAIL** (`test_protocol` **48 assertions**) ;
netns **19 PASS / 0 FAIL**. Contre-preuves mesurées pour R-12, R-13, R-14
(ASan), R-18 ; R-10/R-15/R-16/R-17/R-19/R-20/R-21/R-23 sans oracle dédié.

### w) Quick wins et fuzzing du 2026-11-27 (R-24 à R-30)

Lot de finitions après le catalogue R-1..R-23. **Changement de protocole :
v5** (AAD GCM), montée coordonnée requise.

**R-24 — tri IP numérique.** `src/peers.c` : `peer_cmp_by_ip` compare les
adresses IPv4 en ordre réseau (`inet_pton` + `ntohl`), plus `strcmp`. L'élection
du jeton suit enfin 5 < 42 < 77. *Oracle* : `test_peers_scan` (10.0.0.2 <
10.0.0.9 < 10.0.0.10). *Contre-preuve* : `strcmp` réintroduit → **1 FAIL**.

**R-25 — AAD GCM sur le header, protocole v5.** `include/cdsm_proto.h`,
`src/compress_mem.c`, `src/uncompress_mem.c`, appelants. `epoch` et `orig_size`
(12 octets LE) sont passés en AAD à l'émission et vérifiés à la réception.
Modifier ces champs invalide le tag. Le champ `cipher_size` reste couvert par
la longueur du chiffré et le contrôle structurel. `CDSM_PROTO_VERSION` passe à
**5** : cluster mixte v4/v5 rejeté au handshake. *Oracle* : `test_protocol`
aller-retour avec AAD + AAD altérée rejetée (1 assertion). *Contre-preuve* :
AAD ignorée au déchiffrement → **1 FAIL** (aller-retour).

**R-26 — backoff de jeton.** `src/jetons.c`, `src/peers.c`. Un pair dont
`token_fail_count >= CDSM_IP_PURGE_THRESHOLD` est sauté ; le scan remet ce
compteur à zéro quand il revoit le pair. `fail_count` de diffusion, lui, est
**préservé** d'un scan à l'autre (le handshake peut répondre alors que le port
de données est filtré). `release_jeton` utilise `establish_connection()`
(connect non bloquant borné par `CDSM_CONNECT_TIMEOUT_MS`) au lieu d'un
`connect()` bloquant. Le repli « IP locale absente » ne s'envoie plus le jeton
à soi-même. *Oracle* : `test_peers_scan` (fail_count préservé, backoff remis à
zéro). *Contre-preuve* : préservation retirée → **1 FAIL**.

**R-27 — `perror` résiduels.** `src/libcdsm.c` (`calloc`, `shm_open`,
`ftruncate`, `mmap`, `pthread_mutex_init`) et `src/scanlan.c` (`getifaddrs`)
journalisent via `Log(LOG_ERR, ...)`. Pas d'oracle.

**R-28 — compteurs d'observabilité.** `include/cdsm_shm.h`,
`src/refresh_dsm.c`, `src/refresh_shm.c`, `src/jetons.c`, `src/libcdsm.c`.
Compteurs `stat_snapshots_sent/recv`, `stat_frames_rejected`,
`stat_decrypt_fail`, `stat_echo_skipped`, incrémentés par
`__sync_fetch_and_add` et journalisés en une ligne INFO au `cdsm_cleanup`.
*Oracle partiel* : l'agent netns expose `t` et S6 vérifie `echo > 0` (R-10) ;
les autres compteurs restent observables dans le log de cleanup.

**R-29 — fuzzing du parseur.** `tests/fuzz/fuzz_frame.c`,
`tests/fuzz/README.md`, `cdsm_log_silent` dans `logs.c`. Trois chemins :
framing de transport (`cdsm_recv_block_max`), header crypto + GCM/zlib
(déchiffrement direct avec AAD), aller-retour compression/chiffrement. Build
libFuzzer documenté. Session de validation : **194 105 runs en 31 s**, aucune
trace ASan/UBSan, couverture 75 fonctions (les chemins GCM/HKDF sont atteints).
Pas dans `make check` (clang + libFuzzer).

**R-30 — scénarios netns manquants.** `tests/netns/silent_hold.c`,
`run_tests.sh` : **S9** (client muet sur le listener de données, R-2),
vérification `echo > 0` dans **S6** (R-10) et **S10** (mort du détenteur du
jeton via SIGSTOP, R-3). Baseline netns **25 PASS / 0 FAIL**.
*Contre-preuves* : timeout retiré → S9 échoue ; détection d'écho retirée → S6
échoue ; ré-évaluation de l'élection retirée → S10 échoue.

**Validation (rejouée le 2026-11-27)** : build `-Werror` **0 warning** ;
`make check` **9 PASS / 0 FAIL** (`test_protocol` **48 assertions**) ;
netns complet **25 PASS / 0 FAIL** avec le protocole v5/AAD (S9 client muet,
S10 mort du détenteur, écho R-10) ; fuzzing 194 105 runs sans crash.
Contre-preuves mesurées pour R-24, R-25, R-26, R-2 (S9), R-3 (S10), R-10 (S6) ;
R-27/R-28 sans oracle complet.

### x) CI réelle, jobs ASan/TSan/install et atomiques TSan (R-31 à R-34)

Lot du 2026-12-11 : rendre la CI observatrice (ASan/UBSan, TSan, exercice de
`make install` + `pkg-config`) et fermer les courses que TSan révèle.

**R-31 — `cdsm_global_stop` en `atomic_int`.** `include/cdsm_common.h`,
`src/libcdsm.c` ; les `extern volatile int` locaux de `handshake.c`,
`jetons.c`, `refresh_dsm.c` sont retirés (l'`extern` du header public suffit).
Ce flag est lu **sans verrou** par les cinq threads internes et écrit par
`cdsm_cleanup()` : `volatile` seul ne garantissait ni l'atomicité ni l'absence
de course (TSan : `libcdsm.c` vs `jetons.c:378`). `atomic_int` a la même
disposition qu'`int` : **pas de changement d'ABI ni de layout SHM**.

**R-32 — `stop_thread` en `atomic_int`.** `include/cdsm_shm.h`. Même schéma :
lectures sans verrou dans `scanlan.c`, `refresh_dsm.c`, `refresh_shm.c`,
`jetons.c`, `handshake.c`, écriture au cleanup (TSan : cleanup vs
`scanlan.c:515`). *Constat au passage, laissé tel quel* : `cdsm_cleanup()`
affecte `stop_thread = 1` **deux fois** (l.688 sous verrou, l.691 hors verrou) ;
redondant mais sans effet, désormais atomique des deux côtés.

**R-33 — `listener_fd` en `atomic_int` + `atomic_exchange`.** `include/cdsm_shm.h`,
`src/libcdsm.c` (cleanup), `src/refresh_shm.c` (`close_listener`, `update_shm`).
Le cleanup fermait le fd pendant que `update_shm()` pouvait être dans
`select()`/`accept()` sur le même fd (TSan : `libcdsm.c:695` vs
`refresh_shm.c:119`) ; un double `close()` pouvait fermer un fd réutilisé par
l'application. Seul l'appel qui échange une valeur > 0 ferme ; `update_shm`
capture `lfd` **une fois** par itération et n'utilise que cette valeur.

**R-34 — lectures non verrouillées des harnais.** `tests/unit/test_token_listener.c`
lit `has_jeton` sous `CDSM_GLOBALS_RDLOCK()` ; `tests/unit/test_peers_race.c`
passe son `stop` en `atomic_int` ; `tests/netns/cdsm_lab.c` lit `has_jeton`
sous rdlock. Courses de **test-only**, pas de la bibliothèque.

**Fléche latérale — attente du test jeton.** `test_token_listener` attendait
7 s ; sous ASan en charge, le timeout de 2 s du client silencieux plus la file
d'attente dépassait 7 s (flake observé en concurrence de deux `make check`).
Portée à **15 s**. Ce n'est pas un correctif de la lib.

**CI (`ci/`, commits dans ce lot).**
- `ci/asan.sh` : configure `build-asan` avec
  `-fsanitize=address,undefined -g -O1 -fno-omit-frame-pointer`, puis
  `ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 make check`.
- `ci/tsan.sh` : choisit **clang** (son runtime embarqué) puis gcc en repli ;
  sonde de **liaison** (`-fsanitize=thread` sur un `main` vide) avant de
  configurer `build-tsan` ; lance
  `TSAN_OPTIONS=halt_on_error=1:abort_on_error=1:detect_leaks=0 make check`.
  Échec explicite si aucun runtime ne se lie (gcc Fedora sans `libtsan`).
- `ci/install_check.sh` : `make install DESTDIR=` staging temporaire, vérifie
  `libcdsm.pc` et `include/cdsm/libcdsm.h`, valide `pkg-config` avec
  `PKG_CONFIG_SYSROOT_DIR`, compile **les deux formes d'inclusion**
  (`<libcdsm.h>` et `<cdsm/libcdsm.h>`), puis exécute les deux binaires
  (`cdsm_version()` non vide).
- `.gitlab-ci.yml` : jobs `sanitizer-asan-job`, `sanitizer-tsan-job`
  (installe clang via dnf/apt/apk si absent) et `install-check-job`, tous en
  stage `test`, sur main et MR. Les scripts sont dans le dépôt (pas seulement
  dans le YAML) et rejouables à la main.

**Validation (2026-12-11)** : build normal `-Werror` **0 warning**, `make check`
**9/0** ; ASan **9/0** (rejoué 3×) ; **TSan (clang) 9/0 sans rapport** ;
netns **25/0** ; boucle ASan S1+S3 **3 runs / 0 rapport** ; les trois scripts
`ci/` **RC=0** dans l'arbre et dans un **clone frais simulé** (`configure`
absent → `autoregenere.sh`, puis chaque build sanctifié).
**Pipeline GitLab enfin observé (2026-12-11, via un PAT temporaire)** :
- pipelines **271** (`5f4d1d4`), **272** (`164c703`) et **273** (`b1bb44e`) :
  statut **failed** ; tous les jobs de test sont **skipped**.
- les traces des `build-job` **352**, **358** et **364** montrent un
  **`runner_system_failure` avant toute exécution** : le runner `runner2`
  (executor docker, `online`, `idle`) ne joint pas le démon Docker
  `192.168.0.183:2375` (`dial tcp ... connect: no route to host`) ; la sonde
  locale `curl http://192.168.0.183:2375/v1.56/info` échoue de même (curl
  rc=7). **La cause est l'hôte du runner/docker, pas le YAML ni les scripts.**
- l'UI redirige toujours en 302 vers sign-in ; l'API `/pipelines` répond **200**
  avec le PAT temporaire, 401 avec les identifiants que git utilise.
Conséquence : **aucun job du lot n'a tourné en CI**. Les scripts restent
validés localement et en clone frais. Prochain geste d'infra : remettre le
démon Docker joignable (`192.168.0.183:2375`) ou corriger `docker_host` dans la
config du runner, puis relancer le pipeline.

### y) Pipeline 275 observé : quatre jobs rouges, causes et correctifs (R-35)

Cloud4t0r a réparé le runner (`192.168.0.183:2375` joignable) ; le pipeline
**275** (`114c13a`) a enfin exécuté les jobs. Résultat vérifié par l'API :
`build-job` (377) et `install-check-job` (382) **success** ; `unit-test-job`
(378), `netns-test-job` (379), `sanitizer-asan-job` (380) et
`sanitizer-tsan-job` (381) **failed**. Trois causes distinctes, toutes
reproduites localement.

**R-35 — course réelle sur `first_scan_done` (révélée par TSan en CI).**
`src/scanlan.c` (`update_ips`) testait le champ **hors verrou**, puis le
re-testait sous le verrou de `shm_info->lock` ; `cdsm_init` (`libcdsm.c:565`)
l'écrit sous ce même verrou. TSan :
`WARNING: ThreadSanitizer: data race`, `update_ips` (scanlan.c:506) contre
`cdsm_init` (libcdsm.c:565), révélée par `test_cleanup_global`.
Correctif : la première lecture passe **aussi** sous `lock` ; le log final de
`cdsm_init` utilise la valeur capturée sous verrou (`initialized`) au lieu de
relire `shm_info->shm_initialized` après la boucle d'attente (même course,
`update_dsm`/`refresh_shm` peuvent l'écrire en parallèle). Validation : TSan
**9/0 sans rapport** après correctif.

**Cause des FAIL unit/ASan/TSan : `test_init_fail_threads` dépendait de
`RLIMIT_NPROC`.** Vérifié par sonde : `RLIMIT_NPROC=1` donne `pthread_create
rc=11` en uid 1000, mais `rc=0` en uid 0. Le conteneur CI
(`cloud4t0r/buildenv:fc44-v04`) tourne en **root**, donc la limite n'est
jamais appliquée : le test « réussit » l'init et échoue à l'oracle (8 PASS /
1 FAIL en unit ; 1 FAIL en ASan et TSan).
Correctif : le test **interpose `pthread_create`** dans son propre binaire
(retour `EAGAIN`) ; `-rdynamic` (`tests/unit/Makefile.am`,
`test_init_fail_threads_LDFLAGS`) fait gagner la résolution PLT sur
`libcdsm.so`, vérifié par un essai isolé (`lib_create=11`). `RLIMIT_NPROC`
retiré ; l'interposition de `close()` et le comptage `EBADF` (double close du
label `err_init`) restent. Validation : PASS en uid 1000 **et** en root, en
build normal, ASan et TSan, y compris sous `sudo`.

**Cause du FAIL netns : mauvais nom de paquet et userns indisponibles.**
`dnf install … iproute2 unshare` → `Failed to resolve the transaction: No
match for argument: iproute2` : Fedora fournit `/usr/bin/ip` par le paquet
**`iproute`** (vérifié dans l'image, `iproute-6.17.0-2.fc44`), pas `iproute2`.
`unshare` (util-linux) était déjà présent, `ping` (`iputils`) absent.
Correctif : nouveau script **`ci/netns.sh`** qui installe les outils absents
par distro (`iproute`/`iputils`/`util-linux` via dnf ; `iproute2`/
`iputils-ping`/`util-linux` via apt/apk), vérifie `ip`, `ping`, `unshare`,
`nsenter`, puis **préflight** des user namespaces. Le runner Docker standard
refuse `unshare(CLONE_NEWUSER)` (profil seccomp par défaut ; vérifié dans
l'image : `Operation not permitted`, même en root ou en uid 65534) : dans ce
cas le job affiche **SKIP** explicite et sort 0 au lieu d'échouer sur un
prerequis d'infrastructure. `.gitlab-ci.yml` appelle ce script au lieu du
bloc `dnf install` erroné. Validation locale (userns disponibles sur l'hôte) :
netns **25 PASS / 0 FAIL**.

**Validation du lot (2026-12-11)** : build normal `-Werror` **0 warning** ;
`make check` **9/0** ; ASan **9/0** ; TSan (clang) **9/0 sans rapport** ;
netns **25/0** ; `ci/install_check.sh` **RC=0** ; `shellcheck` des scripts
`ci/` **RC=0** ; YAML `.gitlab-ci.yml` parse.

**Pipeline 276 (`2f09468`) : VERT, observé via l'API.** Les **6 jobs** sont
`success` : `build-job` (383), `unit-test-job` (384), `netns-test-job` (385),
`sanitizer-asan-job` (386), `sanitizer-tsan-job` (387), `install-check-job`
(388). Traces vérifiées : unit **9/0**, ASan **9/0**, TSan **9/0** sans
`ThreadSanitizer` rapporté, `install` OK. **Réserve explicite** : le job netns
était vert parce que `ci/netns.sh` détectait que le profil seccomp Docker du
runner refuse `unshare(CLONE_NEWUSER)` et affichait **NETNS: SKIP** (sortie 0) ;
les **25 scénarios netns ne tournaient donc pas en CI**, seulement en local.
**Levée le 2026-12-13** : `ci/netns.sh` bascule en **mode loopback** sans
privilège et les 25 scénarios y passent — voir §2ac.

### z) D-13 — limite de débit du handshake de découverte

Le handshake répond à n'importe quel nonce par `SHA256(nonce‖secret_étiré)` :
c'était un oracle de brute-force **en ligne** utilisable à la cadence du réseau.
A+E avait rendu chaque candidat coûteux (PBKDF2 600 000 tours), pas l'oracle
limité. Comblement : quota de **fenêtre fixe par IP source** dans
`cdsm_handshake_listener_thread` (`src/handshake.c`).

**Paramètres** (`hs_rl_t`, table de 256 emplacements — couvre un /24 de
sources) : `CDSM_HS_RATE_MAX` réponses par fenêtre `CDSM_HS_RATE_WINDOW`,
défauts **6 / 10 s** (`0` désactive). Un nœud légitime sonde chaque pair une
fois par scan (10 s) : six fois la marge nominale. Au-delà du quota, la
connexion est **acceptée puis fermée immédiatement** : ni lecture (un client
muet ne coûte plus ses 2 s de timeout au thread unique), ni réponse (aucun
oracle). Une ligne de log par IP et par fenêtre, compteur d'observabilité
`stat_handshake_throttled` journalisé au cleanup avec les compteurs R-28
(`handshakes_limites=`).

**Ce que ça ne ferme pas** : c'est un quota **par IP source**, donc une attaque
distribuée depuis N adresses dispose de N quotas. Assumé et documenté (README,
section « Limitations / Securite »). Le serveur reste sans état
cryptographiquement, sans forward secrecy et sans séparation de domaine des
usages — inchangé, voir §3.

**Oracle** : `tests/unit/test_handshake_ratelimit.c` (10e test de `make check`).
Quota 5 / 2 s ; la fenêtre est alignée sur les secondes monotones pour que la
rafale ne chevauche pas une frontière. Assertions : les 5 premières requêtes
reçoivent les 48 octets, la 6e n'obtient aucune réponse, le compteur est
incrémenté, la source est resservie après la fenêtre (pas de bannissement
définitif).

**Contre-preuve rejouée** : limite revoquée dans une copie de `src`
(`hs_rl_allow` → `return 1`), test compilé contre cette copie → **FAIL
« requete au-dela du quota servie (pas de limite) »**, étape 2 exactement.

**Validation (2026-12-13)** : build `-Werror` **0 warning** ; `make check`
**10/0** ; ASan **10/0** ; TSan (clang) **10/0 sans rapport** ; netns **25/0** ;
`ci/install_check.sh` **RC=0**. Aucun changement de protocole : proto reste
**v5**, pas de montée coordonnée nécessaire.

---

### aa) Proto v6 — arbre de clés, handshake ECDHE-PSK, snapshots par session

Conception : `DESIGN_PROTO_V6.md` (validée 2026-12-13). Implémentation sur la
branche `v6`, non déployable par étapes isolées : `CDSM_PROTO_VERSION` passe
d'un coup de 5 à **6**.

**1. Arbre de clés (séparation de domaine).** Le secret étiré n'est plus
utilisé directement. `cdsm_derive_subkeys` (appelée au `cdsm_init`, juste après
PBKDF2) dérive par HKDF-SHA256, sel `cdsm-v6` : `K_hs` (`handshake`),
`K_token` (`token-mac`), `K_name` (`names`). `K_hs` signe les tags du
handshake, `K_token` le MAC du canal jeton (port+2), `K_name` les noms de
logs et de segment (`HMAC(K_name, "log")` / `"shm"`). Les trois clés sont
effacées au cleanup avec le secret. `cdsm_derive_key`/`cdsm_derive_iv` (qui
utilisaient le secret statique) sont **supprimées** : l'API publique change,
assumé par le bump majeur de protocole.

**2. Handshake v6 (ECDHE-PSK, 1 aller-retour).** Requête 100 o
(`version | eph_c 32 | nonce_c 16 | iid_c 16 | tag_c 32`), réponse 80 o
(`eph_s 32 | iid_s 16 | tag_s 32`). `tag_c = HMAC(K_hs, "cdsm-hs-c6" ‖
LE32(version) ‖ eph_c ‖ nonce_c ‖ iid_c)` ; `tag_s` couvre tout le transcript,
y compris `tag_c`. Le serveur **vérifie `tag_c` avant de répondre** : un client
sans PSK n'obtient rien (compteur `handshakes_hors_psk`), ce qui ferme l'oracle
handshake pour les non-membres — le quota par IP (§2z) ne sert plus qu'anti-
flood. Les deux côtés calculent `ss = X25519(eph_priv, eph_pair)` et
`session = HKDF(salt=nonce_c, IKM=ss, info="cdsm-session-v6" ‖ iid_c ‖ iid_s)`,
puis effacent les clés éphémères.

**3. Sessions par pair (`src/sessions.c`).** Table bornée de 256 entrées,
rwlock dédié, deux clés par pair (courante TTL 30 s, précédente grâce 10 s pour
absorber deux handshakes simultanés) ; changement d'iid = purge ; effacement
complet au cleanup. Surcharges de test : `CDSM_SESSION_TTL_MS`,
`CDSM_SESSION_GRACE_MS`. Une clé expirée ne reçoit pas de grâce.

**4. Snapshots chiffrés par session.** La diffusion (`refresh_dsm.c`) et le
flush `pending_init` (`jetons.c`) compressent **une fois** (`cdsm_compress`),
puis chiffrent **par destinataire** (`cdsm_encrypt`) avec la clé de session du
pair et un nonce par frame (`cdsm_derive_frame_key/iv`, labels
`cdsm-frame-key-v6`/`cdsm-frame-iv-v6`). Sans session valide, le pair est sauté
(compteur `trames_sans_session`) et rattrapé au scan suivant ; aucun repli sur
le secret statique. À la réception, la clé est choisie par **IP source** et les
deux clés candidates sont essayées ; échec = rejet journalisé
(`echecs_dechiffrement`).

**5. Conséquences.** Forward secrecy des snapshots (compromission ultérieure du
token ≠ déchiffrement rétroactif), séparation de domaine réelle, plus d'oracle
handshake pour un non-membre. Restent ouverts : mTLS/identité par nœud,
relecture formelle du handshake maison. (Argon2id : fait en v7, §2ab.)

**Oracles.** `test_keys` (KAT de l'arbre, des noms, de la clé/IV de trame, de la
session, X25519 RFC 7748, sensibilité des tags au transcript) et
`test_sessions` (TTL, grâce, purge sur iid, indépendance des IP, effacement).
`test_handshake_ratelimit` vérifie désormais qu'un tag invalide n'obtient
**aucune** réponse avant de tester le quota.

**Contre-preuves rejouées.** (a) `cdsm_sessions_current` forcée à `-1` dans une
copie de `src` : S1 netns **FAIL** (« B n'a pas démarré » — aucun snapshot
n'arrive), 1 PASS / 1 FAIL. (b) Le test de quota échoue si `hs_rl_allow` rend
toujours 1 (voir §2z).

**Validation (2026-12-13, branche `v6`)** : build `-Werror` **0 warning** ;
`make check` **12/0** ; ASan **12/0** ; TSan (clang) **12/0 sans rapport** ;
netns **25/0** ; `ci/install_check.sh` **RC=0** ; fuzzing 131 072 runs sans
rapport ASan/UBSan.

---

### ab) Proto v7 — étirement Argon2id

PBKDF2-HMAC-SHA256 (600 000 tours) est remplacé par **Argon2id** via le
provider par défaut d'OpenSSL (≥ 3.2), sans dépendance supplémentaire :
`m = 64 MiB`, `t = 3`, `p = 1`, `threads = 1`, sortie 32 octets. Le sel passe
de `cdsm-kdf-salt:v1:` à `cdsm-kdf-salt:v2:` (génération du schéma). Coût
mesuré ≈ 0,2 s au démarrage, une seule fois ; `configure` vérifie à
l'exécution que `EVP_KDF_fetch(NULL, "ARGON2ID")` aboutit.

Conséquence : **`CDSM_PROTO_VERSION` 6 → 7** (toutes les clés dérivées
changent), montée coordonnée. OpenSSL **≥ 3.2** requis. Les labels HKDF de
trame (`cdsm-frame-*-v6`) ne changent pas : la construction est identique, seul
le KDF racine change.

**Oracles** : KAT du secret (test_protocol) et de l'arbre/noms (test_keys)
rebasés sur le vecteur Argon2id
`c534c5117f780b5fb1cab5540c9e770baff80846b29e86eff1d4ef2d162360d1` (vérifié
identique à `openssl kdf ... ARGON2ID`). `test_keys` fige les sous-clés.

**Validation (2026-12-13)** : build `-Werror` 0 warning ; `make check` 12/0 ;
ASan 12/0 ; TSan (clang) 12/0 ; netns 25/0.

---

### ac) Harnais loopback — netns en CI sans privilège (2026-12-13)

Le job CI `netns` était vert par **SKIP** : le seccomp du runner Docker refuse
`unshare(CLONE_NEWUSER)`. Le harnais a désormais un **mode loopback** qui ne
demande aucun privilège : les nœuds sont épinglés sur `127.99.0.1`/`.2` (la
route loopback couvre tout `127/8`), le `/dev/shm` est partagé et les segments
sont suffixés par run. **`ci/netns.sh` bascule automatiquement en loopback**
quand les userns sont refusés : les 25 scénarios tournent en CI standard.

Deux knobs de bibliothèque, posés **uniquement par le harnais** :
`CDSM_LAB_LOCAL_IP` (IP locale épinglée, validée contre le CIDR dans
`find_local_ip_in_network_cidr`) et `CDSM_LAB_SHM_TAG` (suffixe des noms de
segment, restreint à `[A-Za-z0-9_-]`).

Deux corrections de bibliothèque révélées par le mode loopback, utiles en
production :

1. **Pré-vol cohérent avec les binds réels.** `cdsm_preflight_ports` testait
   `port+1` et `port+2` sur `INADDR_ANY`, alors que les listeners handshake
   (D-1) et jeton (8c) se lient à l'IP locale. Tester `INADDR_ANY` produisait
   un faux conflit avec tout service sur une autre adresse locale, et rendait
   deux nœuds du même hôte (IP 127.x distinctes) impossibles. Les trois ports
   sont désormais testés sur l'IP locale.
2. **Pas de session avec soi-même.** En loopback, le self-scan a la même IP
   source que les pairs (`127.0.0.1`) : sa session écrasait celle du pair et
   faisait échouer le déchiffrement des snapshots (reproduit : S9,
   « déchiffrement impossible avec les sessions de 127.0.0.1 »). Le serveur
   handshake ne stocke plus de session si `iid_c == cdsm_local_iid`, et le
   client ne stocke pas si `iid_s == cdsm_local_iid`. En complément, chaque
   nœud lie ses sockets sortants à `CDSM_LAB_LOCAL_IP` (helper
   `cdsm_lab_bind_source`), pour que les pairs restent distinguables par IP
   source même à plus de deux nœuds.

**Validation** : mode loopback **25/0**, mode netns **25/0** (régressions),
`make check` 12/0. Contre-preuves existantes inchangées (S7 vérifie le bind
uniquement sur l'IP canonique ; sans le correctif D-1, la sonde sur l'alias
répond).

---

### ad) Relecture du handshake v7 — HS-1 (deadline + concurrence) et HS-3 (EINTR) — 2026-12-14

Relecture du handshake v7 (code, crypto, sessions, appelants). Points solides
confirmés : transcript complet et comparé en temps constant, serveur qui
vérifie `tag_c` avant réponse, X25519 éphémère avec rejet du secret tout-à-zéro,
séparation de domaine, sessions purgées par iid, aucun repli statique.

**HS-1 — slowloris sur le listener handshake (CORRIGÉ, `561e27c`).**
`read_exact()` bouclait sur `read()` avec `SO_RCVTIMEO` 2 s : le timeout est
réarmé à **chaque** lecture partielle, donc 1 octet toutes les 1,9 s gardait
le thread mono-thread bloqué ~190 s pour 100 octets. Même sans drip, le quota
de 6 tentatives / 10 s × 2 s = 12 s > fenêtre permettait à une seule IP de
saturer le listener. Correctif (`src/handshake.c`) : boucle d'événements
`poll()` mono-thread, jusqu'à **16 connexions simultanées** (`CDSM_HS_MAX_CONN`,
> quota par IP), lecture non bloquante (`recv(MSG_DONTWAIT)`), **deadline
absolue fixée à l'accept()** et jamais repoussée ; au-delà, l'emplacement est
fermé. Timeout configurable par `CDSM_HS_READ_TIMEOUT_MS` (défaut 2000 ms).
Plus de thread supplémentaire, donc pas de risque de fuite sur le chemin
`pthread_cancel` de `err_init`. Résidu assumé : un flood **distribué** peut
remplir les 16 emplacements (même limite que le quota par IP).

**HS-3 — `EINTR` non géré côté client (CORRIGÉ, `561e27c`).**
`src/scanlan.c` (`probe_ip`) traite désormais `EINTR` en réessayant dans les
boucles `send()` et `read()` de la réponse, au lieu d'abandonner la sonde.
Pas d'oracle dédié (pas d'injection de signal), validé par relecture et suite
existante.

**Oracle HS-1** : `tests/unit/test_handshake_slow.c` (13e test de `make check`,
timeout surchargé à 1 s). (1) client slowloris 1 octet / 50 ms : la connexion
doit être coupée avant ~2 s (la boucle dure 3 s) ; (2) un client lent en cours
ne doit pas retarder un handshake valide concurrent (> 600 ms = échec).
**Contre-preuve rejouée** : copie de `src` avec la deadline repoussée à chaque
lecture partielle (comportement de l'ancien `read_exact`) → **FAIL « client
lent toujours ouvert apres 3 s (deadline ignoree) »** ; la propriété de
concurrence n'a pas de contre-preuve séparée.

**Validation (2026-12-14)** : build `-Werror` **0 warning** ; `make check`
**13/0** ; test lent **5 runs PASS** ; ASan **13/0** ; TSan **13/0 sans
rapport** (un run lancé en parallèle d'ASan a vu `test_token_listener` échouer
sur le timing ; relancé seul → 13/0) ; netns **25/0** en mode netns **et**
loopback ; `ci/install_check.sh` **RC=0**.

**Lot suivant (`9edb6c1`, 2026-12-14)** :
- **HS-4 (CORRIGÉ)** : `cdsm_hkdf_info` et `cdsm_hmac_tag` (`src/cdsm_crypto.c`)
  effacent `prk`, `t1`, `block`, `full` avec `OPENSSL_cleanse` (et aussi sur
  les chemins d'échec) au lieu de `memset`, que le compilateur peut éliminer.
- **HS-5 (CORRIGÉ)** : commentaires et messages périmés « PBKDF2 » remplacés
  par Argon2id / « PBKDF2 en v4-v6 » dans `handshake.c`, `cdsm_crypto.c`,
  `cdsm_proto.h`, `cdsm_crypto.h`, `cdsm_common.h`, `libcdsm.c` et
  `test_protocol.c`. Les mentions historiques de README/SESSION/DESIGN sont
  conservées. Validation : `make check` 13/0, ASan 13/0, TSan 13/0 sans rapport.

**Résidu assumé — HS-2 (documenté, non corrigé)** : rejeu d'un hello valide.
Un attaquant qui rejoue un `tag_c` capturé depuis une autre IP source
déclenche un X25519 et stocke une session qu'il **ne peut pas dériver** (il
n'a pas l'éphémère privé client, détruit après le handshake) ; il ne peut ni
déchiffrer ni usurper. Effet limité à la rotation de la table de 256 sessions
en attaque **distribuée** (une IP = un emplacement) et au coût X25519. Fermer
ce résidu demanderait une confirmation de clé côté client (échange
supplémentaire, bump de protocole) ; assumé en l'état et documenté dans
README (Limitations / Securite) et `DESIGN_PROTO_V6.md`.

---

### ae) Hook de merge F-1 (M1) — 2026-12-14

**`libcdsm` (`d8ef744`)** :
- `include/cdsm_shm.h` : `cdsm_merge_fn_t` et champs `merge_fn`/`merge_ctx`
  en fin de `cdsm_shm_info_t` ; API `cdsm_set_merge_fn(h, fn, ctx)`
  (protégée par `h->lock`).
- `src/refresh_shm.c` : si un hook est installé, la fusion est toujours
  tentée (l'epoch globale n'est plus un critère de rejet) ; le callback est
  appelé **sous `cdsm_shm_lock`** avec le payload clair, doit fusionner et
  réécrire `shm_ptr`, retourne `1` (changé), `0` (inchangé) ou `<0` (rejet :
  frame comptée `stat_frames_rejected`, epoch non adoptée). Après succès :
  epoch adoptée = `max(locale, distante)`, `shm_initialized=1` et
  `remote_crc_valid=0` pour laisser `update_dsm` rediffuser l'union ; un merge
  sans changement ne masque pas une mutation locale en attente. Sans hook, le
  `memcpy` historique reste inchangé.
- `src/libcdsm.c` : implémentation de `cdsm_set_merge_fn` (commit `d8ef744`).

**Agent cbash (`6a884bf`)** :
- `cdsm-agent` accepte `--token/--cidr/--port` (avec `--budget`, segment
  `budget+4` octets) et installe le hook ; layout SHM
  `[u32 wire_len LE][wire libvars][zeros]`.
- Écritures locales et merge prennent les verrous dans l'ordre
  `cdsm_shm_lock` → `st.lock` (pas d'inversion avec le callback).
- `cbash_vars_merge_ex(..., int *changed)` expose le drapeau « changé ».
- Test `test_transport.py` (12 assertions) : deux agents loopback
  `127.99.0.1/.2`, clés concurrentes conservées, même clé → même gagnant LWW
  des deux côtés, tombstone propagée, builtin `shared_export` sur A →
  `shared_sync` sur B.

**Validation (2026-12-14)** : `libcdsm` : `make check` **13/0**, ASan **13/0**,
TSan **13/0 sans rapport**, netns **25/0**, `ci/install_check.sh` RC=0.
`cbash` : table **367**, RPC **57**, builtin **8**, transport **12**
assertions ; `check-asan` propre. Limites M1 : un seul client RPC à la fois,
agent mono-nœud sans système systemd (M3), redémarrage agent/`max_seen` à
traiter en M2.

---

### af) M2 cbash — reprise agent, binaire, builtins étendus — 2026-12-14

- **Barrière de reprise** : après `cdsm_init` + hook + chargement du segment,
  l'agent attend le premier snapshot si des pairs existent et que
  `shm_initialized` est faux (`CDSM_AGENT_SYNC_TIMEOUT_MS`, défaut 5000 ms,
  max 60 s). Sans cela, une écriture immédiate après redémarrage partait avec
  `max_seen=0` et perdait au merge. Un cluster vide ou injoignable n'est pas
  bloqué au-delà du timeout (avertissement loggé).
- **Redémarrage brutal testé** : B est tué par SIGKILL (pas de `cdsm_cleanup`),
  puis relancé ; le socket/segment périmés sont repris, A garde l'état, B
  recharge `max_seen`/les clés A avant d'accepter `RKEY`. Test transport
  **17 assertions**, stable 3 runs + ASan agent.
- **Valeurs binaires** : `SET/GET` RPC transportent des octets avec NUL
  (test agent, `64 assertions`).
- **Builtins étendus** : `shared_status`, `shared_get`, `shared_unset`,
  `shared_list` (en plus de `shared_export`/`shared_sync`) ; test builtin
  **11 assertions**.
- Totaux `cbash` : table **367**, RPC **64**, builtin **11**, transport
  **17** ; `check-asan` propre.
- **M3 partiel (`ef9145b`)** : socket activation systemd (`LISTEN_FDS`/
  `LISTEN_PID`, fd 3), options réseau par variables d'environnement protégées
  (`CBASH_TOKEN/CIDR/PORT/BUDGET/GROUP`), unités `packaging/cbash-agent@.socket`
  et `.service`, compte `cdsm-agent` + groupe `cdsm`, token hors ligne de
  commande. Auth groupe vérifiée avec `setpriv` : client d'un autre uid avec
  le bon gid accepté, hors groupe refusé. Test `check-socket` PASS.
  **CI cbash livrée (`b98487c`)** : `.gitlab-ci.yml` (build, unit+ASan,
  intégration), clone `libcdsm` via `CI_JOB_TOKEN` (allowlist ajoutée) ;
  pipeline **293** vert 3/3 (table 367 normal+ASan, agent 64, builtin 11,
  socket activation, transport 17). Unités validées par
  `systemd-analyze verify --root`, auth multi-uid réelle avec un second compte
  local (uid 1002, gid autorisé). **M3 v1 clos** avec deux limites assumées :
  pas de push `SUBSCRIBE`/`NOTIFY` (pull via `shared_sync`/`PROMPT_COMMAND`),
  pas de GC des tombes (table bornée par le budget). Ajout M3 : cible
  `make install DESTDIR=`, helper `packaging/cbash.bash` (chargement des
  builtins + `PROMPT_COMMAND=shared_sync`), complétion bash, validés en
  staging ; pipelines **298** (`libcdsm`, netns 25/0 avec fix S1), **297** et
  **299** (`cbash`) verts.
- **RPM (2026-12-15)** : `packaging/libcdsm.spec` + `ci/build_rpm.sh` + job `rpm-job` (artifact `rpm/libcdsm-1.0.0-1.fc44.x86_64.rpm`, `expire_in: never`, Generic Packages sur tag). Pipeline **320** : `rpm-job` success ; `netns-test-job` a encore flaké. `INSTALL.md` (RPM + sources) ajouté.
- **M4 stratégie** : patch maintenu dans `cbash/bash/cbash-cluster.patch` (pas de fork/sous-module pour l'instant ; script/CI reconstruisent bash Savannah + patchs GNU, garde-fou patchlevel 15).
- **M4 démarré (`93e7f9f`)** : reconnaissance bash Savannah **tag `bash-5.3` +
  patchlevels 1..15**, patch minimal `cbash-cluster.patch` (att `att_cluster`,
  `declare -C`, hook `cbash_set_var_hook`) appliqué, **compilé** depuis les
  sources Savannah ; plan figé dans `cbash/docs/M4_PLAN.md`. `-c` reste
  `att_capcase`. **Hook builtin validé (`check-m4`, 13 assertions)** :
  `declare -C FOO=bar`, `FOO=...` et `unset FOO` propagent SET/UNSET vers
  l'agent ; `declare -p` affiche `C` ; `declare -C -a` refusé ; attributs `C`/`x`
  orthogonaux ; **hook de prompt interne** (`cbash_run_prompt_hook`) synchronise
  avant chaque invite sans `PROMPT_COMMAND` ; `cbash --version` affiche
  `cbash 0.1.0@cloud4t0r` en plus de la version GNU bash. **CI M4 livrée** :
  `bash/build_patched.sh` (Savannah + patchs officiels GNU `bash53-001..015`,
  repli tarball GNU) et job `m4-bash-patch-job` ; pipeline `cbash` **311**
  vert 4/4, `check-m4` **13 assertions PASS**.
- **Flake netns CI S2 (pipeline 291)** : `A n'a pas recu la valeur de B`. Cause
  établie sur trace : B peut rendre `cdsm_init` en mode solo avant d'avoir vu
  A ; S2 écrit alors depuis B, puis le snapshot initial **vide** d'A (epoch
  supérieure) écrase la valeur de B dans le modèle `memcpy` legacy, et B ne la
  rediffuse plus. Correctif harnais : S1 attend `init=1` dans `node.log` de B
  (preuve d'application du snapshot initial d'A) avant S2. Validation locale :
  S1/S2 loopback 5 runs PASS, suites complètes loopback **25/0** et netns
  **25/0**. Le modèle legacy reste sujet à cette course en bootstrap ; le hook
  de merge F-1 l'élimine.

---

## 3. Défauts encore ouverts

| # | Défaut | Fichier | Priorité |
|---|---|---|---|
| **D-5** | **CORRIGÉ** — robust mutex dans le segment (voir §2f). Deadlock par sémaphore POSIX nommé remplacé. 15 PASS / 0 FAIL, ASan+UBSan clean. | `include/cdsm_shm.h`, `src/libcdsm.c` | ✅ P0 |
| **D-?** | **Collision d'epoch** — **CORRIGÉ** (voir §2g). Epoch initiale aléatoire + acceptation epoch inférieure pendant init. 15 PASS / 0 FAIL. | `src/libcdsm.c`, `src/refresh_shm.c`, `src/cdsm_crypto.c/h` | ✅ P0 |
| **D-8** | **CORRIGÉ** (voir §2h) — vérifications `pthread_create`/`malloc`/`strdup` ajoutées, nettoyage en cas d'échec. | `src/libcdsm.c`, `src/scanlan.c`, `src/jetons.c` | ✅ P1 |
| **D-7** | **CORRIGÉ** (voir §2h) — `localtime()` remplacé par `localtime_r()` thread-safe. | `src/logs.c` | ✅ P1 |
| **D-11** | **CORRIGÉ** (voir §2i) — permissions 0600, `umask(0)` retiré, token hashé dans les noms de fichiers. | `src/logs.c`, `src/libcdsm.c` | ✅ P1 |
| **D-14** | **CORRIGÉ** (voir §2p) — rejet journalisé des snapshots de taille différente (avant epoch/déchiffrement) ; `ftruncate` conditionnel + tracé ; `data_size` enfin vérifié. Oracle : scénario S8. | `src/refresh_shm.c`, `src/libcdsm.c` | ✅ P2 |
| **D-12** | **CORRIGÉ** (voir §2q) — HKDF-SHA256 deux labels, IV indépendant de la clé ; proto bumpé à v3 (montée coordonnée, rejet handshake sinon). | `src/cdsm_crypto.c` | ✅ P2 |
| **D-13** | **CORRIGÉ (v6 + v7)** — voir §2r, §2z, §2aa et §2ab : Argon2id (v7), quota handshake par IP (v5), arbre de clés + handshake ECDHE-PSK X25519 + snapshots par session (v6). Restent hors D-13, comme limites assumées : mTLS/identité par nœud, relecture formelle du handshake maison. | `src/handshake.c`, `src/cdsm_crypto.c`, `src/sessions.c` | ✅ P2 |

### Findings de la revue du 2026-11-27 (hors catalogue D-*)

Relecture complète après les trois correctifs hors catalogue de §2t. **Statut :
R-1 à R-23 traités** (§2u pour P0/P1, §2v pour P2). Limites résiduelles
documentées : le payload SHM reste non sérialisé (R-11) et les anciens noms de
segment token-* ne sont plus reconnus (R-12).

| # | Défaut | Fichier | Priorité |
|---|---|---|---|
| **R-1** | `cdsm_cleanup()` ne remet pas `cdsm_current_instance` à `NULL` : UAF après cleanup (`cdsm_get_epoch`, `cdsm_enqueue_pending_init`), fuite des copies token/CIDR au second `cdsm_init`. | `src/libcdsm.c` | ✅ P0 |
| **R-2** | Listener de snapshots : pas de `SO_RCVTIMEO` sur le socket accepté (un client muet gèle le thread unique) ; allocation jusqu'à `CDSM_MAX_FRAME_SIZE` avant lecture du corps. | `src/refresh_shm.c` | ✅ P0 |
| **R-3** | Jeton : `wait_passive_for_token()` sans borne, réélection testée seulement avant l'attente ; `release_jeton()` garde le jeton si l'IP locale est absente de la table. | `src/jetons.c`, `src/refresh_dsm.c` | ✅ P0 |
| **R-4** | `broadcast_shm_to_cluster()` lit `inst->shm_epoch` hors verrou : une frame peut porter l'epoch d'un snapshot distant avec les données locales. | `src/refresh_dsm.c` | ✅ P0 |
| **R-5** | Frames rejetées silencieuses : branches vides (`remaining != cipher_size`, `cipher < tag`) et `rlen <= 0` ignoré ; README annonce un log. | `src/refresh_shm.c`, `src/protocol.c` | ✅ P1 |
| **R-6** | Un scan vide (`new_count == 0`, tous les probes en échec) purge **toute** la table des pairs. | `src/scanlan.c`, `src/peers.c` | ✅ P1 |
| **R-7** | Aucune validation du port : `0`, négatif ou ≥ 65534 acceptés ; `port+1`/`port+2` débordent en 16 bits. | `src/libcdsm.c` | ✅ P1 |
| **R-8** | Aucune validation de `shm_size` : 0 accepté (sync probablement impossible), > `CDSM_MAX_PLAIN_SIZE` accepté mais compression toujours refusée. | `src/libcdsm.c` | ✅ P1 |
| **R-9** | `token_fail_count` incrémenté/remis à zéro mais jamais lu ; `extern int *cdsm_token_fail_counts` sans définition. | `src/peers.c`, `src/jetons.c`, `include/cdsm_common.h` | ✅ P1 |
| **R-10** | Chaque snapshot reçu était re-diffusé (« écho ») : le CRC local change, `update_dsm` le traitait comme mutation locale, epoch++ et broadcast. Corrigé : `remote_crc` mémorisé sous verrou, comparaison au CRC copié avant décision de diffusion. | `src/refresh_dsm.c`, `src/refresh_shm.c`, `include/cdsm_shm.h` | ✅ P2 |
| **R-11** | Endianness : le README annonce LE, le header crypto et le payload SHM étaient copiés en natif. Corrigé : header crypto en **LE explicite** (`cdsm_put/get_le*`) ; le payload SHM reste natif, donc endianness/layout identiques requis (documenté). | `src/refresh_dsm.c`, `src/refresh_shm.c`, `src/cdsm_shm.h` | ✅ P2 |
| **R-12** | Le token apparaissait dans le nom du segment `/dev/shm/cdsm_shm_<token>_<port>`. Corrigé : nom dérivé d'une empreinte du **secret étiré** + port. | `src/libcdsm.c`, `src/cdsm_crypto.c` | ✅ P2 |
| **R-13** | Validation CIDR laxiste (`atoi`) : `10.0.0.0/24abc` était accepté comme `/24`. Corrigé par `cdsm_parse_prefix` strict (chiffres nus, 0..32). | `src/scanlan.c`, `src/cdsm_crypto.c` | ✅ P2 |
| **R-14** | Pointeurs rendus hors verrou : `cdsm_peer_min_ip()` (inutilisée) et `min_ip` dans `update_ips` après `WRUNLOCK`. Corrigé : copie thread-local / copie sous verrou. | `src/peers.c`, `src/scanlan.c` | ✅ P2 |
| **R-15** | OOM : `strdup` non vérifié dans `cdsm_peers_replace_locked`, puis `strcmp(NULL, ...)` dans `update_ips` → SEGV. Corrigé : `strdup` vérifié et garde dans la boucle. | `src/peers.c`, `src/scanlan.c` | ✅ P2 |
| **R-16** | `Log()` : `lockf` par processus (pas par thread) ; verrou `/tmp` sans `O_NOFOLLOW` ; `localtime_r` non testé ; pas de rotation. Corrigé : mutex de threads, `O_NOFOLLOW|O_CLOEXEC`, repli `localtime_r`, rotation 10 Mio `.1`. | `src/logs.c` | ✅ P2 |
| **R-17** | `uncompress_mem.c` utilise `perror` (stderr) là où le reste utilise `Log` (fichiers). Corrigé. | `src/uncompress_mem.c` | ✅ P2 |
| **R-18** | Échec de `cdsm_init` : copies token/CIDR laissées allouées ; `pthread_rwlock_init` rappelé sur un rwlock déjà initialisé. Corrigé : validation avant copie, libération sur échec, second init refusé, rwlock initialisé une fois. | `src/libcdsm.c` | ✅ P2 |
| **R-19** | `ensure_listener` : `sockaddr_in` non zéroïsé, retours `fcntl` non vérifiés. Corrigé. | `src/refresh_shm.c` | ✅ P2 |
| **R-20** | `cdsm_cleanup(NULL)` construit `shm_name` avec `%s` sur un `token` possiblement `NULL` (UB C). Corrigé. | `src/libcdsm.c` | ✅ P2 |
| **R-21** | Aucun `FD_CLOEXEC` sur sockets/fichiers ; une application qui `exec` hérite des fds. Corrigé : `SOCK_CLOEXEC`, `O_CLOEXEC`, `FD_CLOEXEC` sur `accept`/`fopen`. | divers | ✅ P2 |
| **R-22** | README contradictoire : la réélection est décrite comme implémentée ailleurs, mais le schéma du cycle dit « non implémenté ». | `README.md` | ✅ P2 (doc) |
| **R-23** | `sample.c` écrivait sans `cdsm_shm_lock` : la démo de référence pouvait produire des snapshots déchirés. Corrigé : lecture/écriture sous verrou. | `src/sample.c` | ✅ P2 |
| **R-31** | `cdsm_global_stop` en `volatile int` : lu sans verrou par 5 threads internes, écrit par cleanup → course TSan. Corrigé : `atomic_int` (même ABI). | `include/cdsm_common.h`, `src/libcdsm.c` | ✅ P2 |
| **R-32** | `shm_info->stop_thread` en `volatile int` : course cleanup vs lecture sans verrou (`scanlan.c:515`), TSan. Corrigé : `atomic_int`. | `include/cdsm_shm.h` | ✅ P2 |
| **R-33** | `shm_info->listener_fd` : cleanup et `update_shm()` pouvaient fermer le même fd (double close, fd réutilisé par l'app). Corrigé : `atomic_int` + `atomic_exchange`, copie locale `lfd` par itération. | `include/cdsm_shm.h`, `src/libcdsm.c`, `src/refresh_shm.c` | ✅ P2 |
| **R-34** | Harnais : `test_token_listener` lisait `has_jeton` sans rdlock, `test_peers_race` avait `stop` en `volatile`. Corrigé : rdlock / `atomic_int` ; attente jeton portée à 15 s (flake ASan). | `tests/unit/*`, `tests/netns/cdsm_lab.c` | ✅ P2 (tests) |

### Heap-UAF S3.1 : élucidé — R-14

Le heap-use-after-free intermittent de S3.1 est **reproduit et identifié**.
Pile capturée sous ASan sur la révision **`d8c4fef`** (avant R-14) :

```
ERROR: AddressSanitizer: heap-use-after-free
READ of size 1 in strcmp
  #1 update_ips                    src/scanlan.c:479
freed by thread T0:
  #1 cdsm_peers_replace_locked     src/peers.c:99
  #2 cdsm_init                     src/libcdsm.c:510   (scan initial)
allocated by thread T5:
  #1 generate_peers                src/scanlan.c:427
  #2 update_ips                    src/scanlan.c:440
```

**Cause exacte** : `update_ips` capturait `const char *min_ip = cdsm_peers[0].ip`
sous WRLOCK, puis lisait ce pointeur **après** `WRUNLOCK` dans
`strcmp(min_ip, local_ip_tmp)`. Entre-temps, le scan initial de `cdsm_init`
(thread principal) remplaçait la table et `cdsm_peers_replace_locked` faisait
`free(cdsm_peers)`. Le pointeur devenait pendulaire. C'est **R-14**, corrigé
par copie de l'IP minimale sous verrou (`min_copy`) et par le buffer
thread-local de `cdsm_peer_min_ip()`.

**Reproduction / validation** :
- ancienne révision `d8c4fef`, boucle ASan S1+S3 : rapport au **run 14/15** ;
- révision courante, **33 runs S1+S3 propres** après correction du harnais
  S3.1 (attente de l'événement, plus de `sleep 2`), aucun rapport ;
- script : `tests/netns/run_asan_loop.sh [N] [outdir]` (compile le lab
  ASan+UBSan, garde les workdirs et les rapports `asan.<pid>`).

**Core dump jamais reproduit** : l'UAF de S3.1 est de la même famille (lecture
tas après `free`), mais aucun stack de core n'a été conservé. Le lien avec le
core observé reste **probable, non prouvé**. Le core n'a pas été reproduit
depuis ; les deux candidats documentés (D-2 et UAF réélection §2k) sont
corrigés, et celui-ci l'est aussi.

### Risque résiduel le plus sérieux : collision d'epoch

**CORRIGÉ** (voir §2g) : epoch initiale aléatoire 64 bits + acceptation
d'epoch inférieure pendant l'init. La collision redevient quasi impossible
(2^-64) et la synchronisation initiale reste possible quel que soit l'ordre
des epochs.

---

## 4. Tests

### `make check` — tests unitaires (depuis le dossier de build)

```sh
cd build && make check        # 20 PASS / 0 FAIL attendu
```

Le même jeu de 20 tests est rejoué sous ASan (`ci/asan.sh`, **20/0**) et sous
TSan (`ci/tsan.sh`, **20/0 sans rapport**) — c'est l'oracle des courses
inter-threads ; voir §2x.

Vingt programmes dans `TESTS` (exécutés par `make check`) ; `torn_bench` reste
un benchmark non lancé par check :

| Test | Ce qu'il couvre |
|---|---|
| `test_protocol` | **48 assertions** : protocole (SIGPIPE, aller-retour, rejets header/CRC), borne de trame (R-2), encodage LE (R-11), parsing CIDR strict (R-13), matériaux GCM D-12 (IV ≠ préfixe de la clé, KAT HKDF), AAD header/altération (R-25), étirement D-13 (KAT du secret, normalisation du sel, heuristique d'entropie) |
| `test_peers_race` | course table des pairs / réélection — **fatal sous ASan** si l'UAF revient, silencieux sinon |
| `test_init_args` | refus propres de token NULL/vide/trop long, CIDR NULL/vide, port hors [1,65533] et `shm_size` nul/trop grand (R-7/R-8) |
| `test_token_listener` | un client silencieux ne gèle plus la circulation du jeton |
| `test_init_fail_threads` | échec `pthread_create` forcé par interposition dans le binaire de test (indépendant de l'uid, `-rdynamic`) ; nettoyé sans double close ni cancel garbage |
| `test_scan_local` | `find_local_ip_in_network_cidr` (inet_ntop, appels concurrents, interposition de l'ancienne `inet_ntoa`, refus CIDR strict R-13) |
| `test_peers_scan` | un scan vide ne purge pas la table, un scan non vide purge les absents (R-6), copie `peer_min_ip` valable après free (R-14), tri numérique et préservation `fail_count`/backoff (R-24/R-26) |
| `test_cleanup_global` | init/cleanup/init sans globale pendante (R-1), nom de segment sans token (R-12), second init refusé et retry après échec (R-18), `cleanup(NULL)` sûr et idempotent (R-20) |
| `test_token_liveness` | ré-élection pendant l'attente du jeton (R-3) |
| `test_handshake_ratelimit` | handshake v6 : tag invalide = aucune réponse ; quota par IP source (5/1 s) : 5 servies, 6e refusée, compteur, reprise après la fenêtre |
| `test_handshake_slow` | HS-1 : deadline absolue contre client slowloris (1 octet/50 ms, timeout 1 s) et handshake valide servi concurremment à un client lent |
| `test_keys` | arbre de clés (KAT K_hs/K_token/K_name), noms log/shm, KAT clé/IV de trame et session, X25519 RFC 7748, sensibilité des tags au transcript |
| `test_sessions` | TTL/grâce des clés de session, purge sur changement d'iid, indépendance des IP, invalidation et effacement |
| `test_compress` | `cdsm_compress`/`cdsm_encrypt`/`cdsm_decrypt_uncompress` : aller-retour binaire et combiné, arguments NULL, tag/ciphertext/AAD altérés, capacité insuffisante, `original_len > CDSM_MAX_PLAIN_SIZE` |
| `test_connect` | `establish_connection` : succès loopback, IP invalide, port fermé (ECONNREFUSED), `CDSM_LAB_LOCAL_IP` valide/invalide, `CDSM_CONNECT_TIMEOUT_MS` invalide |
| `test_delta` | payload interne v8 : plein, delta simple/multiple, repli plein si delta plus gros, rejets structurels (kind, troncature, bornes, nb patchs, octets en trop) |
| `test_delta_frag` | fragmentation v9 : plein 150 Ko en 3 fragments, delta court non fragmenté, delta ~100 Ko en 2 fragments, réassemblage + application |
| `test_refresh_frag` | réception fragmentée dans `update_shm` : plein/delta fragmentés, doublon, nouvelle epoch qui abandonne l'ancien assemblage, fragment mal formé rejeté |
| `test_delta_send` | `broadcast_shm_to_cluster` : plein initial, deltas enchaînés (base_epoch/base_crc, application), repli après échec de connexion, plafond `CDSM_DELTA_MAX_STREAK`, mode merge, delta trop gros |
| `test_refresh_shm` | `update_shm` : plein/delta acceptés, delta mauvaise base, obsolète, payloads invalides, D-14, corps incohérent/trop court, sans session, échec de déchiffrement, merge accepté/rejeté/delta ignoré, verrou SHM indisponible, epochs ==/< non initialisé, trame invalide, arrêt |

`test_peers_race` ne devient un oracle fort que sous ASan :

```sh
gcc -g -O1 -fsanitize=address,undefined -DHAVE_CONFIG_H -Ibuild -Iinclude -Isrc \
    -o /tmp/test_peers_race tests/unit/test_peers_race.c $(ls src/*.c | grep -vE "sample|cdsm_view|cdsm_node") \
    -lssl -lcrypto -lz -lpthread && /tmp/test_peers_race
```

### `tests/netns` — intégration réseau (netns ou loopback)

```sh
cd build/tests/netns && ./run_tests.sh                 # auto : netns si possible
CDSM_LAB_MODE=loopback ./run_tests.sh                  # sans privilège (CI)
CDSM_LAB_MODE=netns ./run_tests.sh                     # force les namespaces
```

Deux modes, même suite et mêmes assertions : **netns** (veth + `/dev/shm`
privé, user namespaces) et **loopback** (nœuds sur `127.99.0.x`, `/dev/shm`
partagé avec segments suffixés, sockets sortants liés à l'IP locale). Détails
et prérequis : `tests/netns/README.md` et §2ac.

10 scénarios : convergence (S1), pureté de topologie (S2), redémarrage rapide
(S3), contrôle scan intermédiaire (S4), lecture déchirée + écho (S6), alias
locaux (S7), tailles SHM différentes (S8), client muet sur le listener de
données (S9), mort du détenteur du jeton (S10), arrêt propre (S5).
**Baseline courante : 25 PASS / 0 FAIL dans les deux modes** (2026-12-13) —
l'échec S3 observé pendant une session était un bug du harnais (grep sur un nom
de log en clair, cassé par D-11), corrigé en `f25bcfa`, voir §2o.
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
`CDSM_LAB_BIN` pointe vers un binaire de lab alternatif (ex. compilé sous ASan).

### `tests/fuzz` — fuzzing du parseur

`tests/fuzz/fuzz_frame.c` couvre trois chemins : framing de transport
(`cdsm_recv_block_max`), header crypto + GCM/zlib avec AAD, et aller-retour
compression/chiffrement. `cdsm_log_silent` coupe les logs par itération.
Build libFuzzer et mode fichier documentés dans `tests/fuzz/README.md`.
Session de validation : **194 105 runs en 31 s**, aucune trace ASan/UBSan.

### Boucle ASan S1+S3

`tests/netns/run_asan_loop.sh [N] [outdir]` compile le lab ASan+UBSan et rejoue
S1+S3 (S3.1 incluse) en gardant les workdirs et les rapports `asan.<pid>`.
A servi à reproduire le heap-UAF S3.1 sur `d8c4fef` (R-14) et à vérifier
33 runs propres après correction. Rejouée sur la base atomique le 2026-12-11 :
**3 runs / 0 rapport**.

### Sanitizers et CI (`ci/`)

| Script | Oracle | Baseline |
|---|---|---|
| `ci/asan.sh` | suite unitaire ASan+UBSan, `abort_on_error=1` | **20 PASS / 0 FAIL** |
| `ci/tsan.sh` | suite unitaire TSan via **clang**, `halt_on_error=1` | **20/0, aucun rapport** |
| `ci/coverage.sh` | couverture `gcov` : `make check` + harnais loopback | **20/0, 25/0, 81,3 % des lignes** |
| `ci/install_check.sh` | `make install DESTDIR=` staging + `pkg-config`, deux formes d'inclusion | **RC=0**, versions consommées |
| `ci/netns.sh` | netns si userns disponibles (outils par distro), sinon **loopback** sans privilège | **25/0** dans les deux modes ; plus de SKIP |

Jobs `.gitlab-ci.yml` : `sanitizer-asan-job`, `sanitizer-tsan-job`
(installe clang si absent), `install-check-job` et `lint-job` (shellcheck
`-S warning` + syntaxe Python), stage `test`, main + MR ; `fuzz-job` et
`coverage-job` (couverture gcov) tournent uniquement sur un schedule de
qualité portant la variable `CI_QUALITY=1` (le schedule fréquent issues/PR
toutes les 10 min ne les lance pas). `github-mirror-job` a `needs: []` : il
démarre sans attendre les stages précédents et n'est plus bloqué par un test
rouge.
Les scripts sont dans le dépôt et rejouables à la main ; ils régénèrent
`configure` s'il est absent (clone frais). Validation 2026-12-11 dans l'arbre
**et** en clone frais simulé, les trois RC=0 ; pipeline GitLab observé (§2x,
§2y) : `build`/`install-check` verts, les quatre jobs de test rouges corrigés
dans le lot courant.

### Contre-preuves : chaque test échoue sans son correctif

| Test | Avec le correctif | Défaut réintroduit |
|---|---|---|
| S3 (détection iid) | PASS | **FAIL** — B bloqué 30 s, `epoch=1` pendant que le pair est à `epoch=5` |
| S6 (lecture déchirée) | 0 déchirure / 159 réceptions | **52 déchirures / ~110** — `pat=36363636363535` |
| S7 (alias, D-1) | 2 PASS (1 hôte, 1 adresse à l'écoute) | **2 FAIL** — 2 hôtes, le listener répond sur `.1` **et** `.7` |
| S8 (tailles SHM, D-14) | 3 PASS (rejet tracé, rien d'appliqué) | **2 FAIL** — l'état de B est appliqué à A : troncature silencieuse |
| S9 (client muet, R-2) | 2 PASS (A reçoit B malgré le client muet) | **1 FAIL** — A reste bloqué > 12 s, aucun snapshot |
| S10 (mort du détenteur, R-3) | 3 PASS (B reprend le jeton) | **2 FAIL** — B reste bloqué, `token=0` |
| S6 (`echo`, R-10) | `echo > 0` | **1 FAIL** — `echo=0`, les états reçus sont re-diffusés |
| Boucle ASan S1+S3 (R-14) | 33 runs propres | `d8c4fef` : **heap-use-after-free** run 14/15 (`min_ip` après `WRUNLOCK`) |
| D-12 (HKDF, `test_protocol`) | 5 PASS (IV ≠ préfixe, KAT, round-trip) | **3 FAIL** — IV == préfixe de la clé, KAT hors vecteurs |
| D-13 (PBKDF2, `test_protocol`) | 12 PASS (KAT secret, normalisation, sel, entropie) | **3 FAIL** avec itérations 600000→1 (KAT secret + clé + IV) ; **2 FAIL** avec le sel sur CIDR non normalisé. Contre-épreuves **consignées au commit, non rejouées** |
| D-5 (hors dépôt) | P2 démarre et travaille (`rc=0`) | **BLOCK** — `timeout 25 s`, sémaphore resté à 0. Contre-preuve **pas encore rejouée** |
| `test_protocol` | 30 PASS | **FAIL** — « SIGPIPE a ete delivre au handler » |
| `test_handshake_ratelimit` (D-13) | 4 PASS (quota respecté, reprise après fenêtre) | **FAIL** — « requete au-dela du quota servie (pas de limite) » (`hs_rl_allow` → `return 1`, rejoué) |
| S1 netns (v6, sessions) | 2 PASS (B reçoit l'état initial) | **1 PASS / 1 FAIL** — « B n'a pas démarré » : `cdsm_sessions_current` forcée à `-1`, aucun snapshot chiffré (rejoué) |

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

1. ~~**D-1, D-5, collision d'epoch, D-8/D-7, D-11**~~ — **faits** (voir §2e–h, §2i).
2. ~~**Industrialisation**~~ — **faite** (voir §2j) : hardening, pkg-config,
   tests dans autotools, CI, install headers + statique/dynamique.
3. ~~**CI cassée, `make check` inerte, UAF réélection, robustesse, hygiène**~~ —
   **faits** (voir §2k–n).
4. ~~**S3 intermittent**~~ — **fausse piste corrigée** (voir §2o) : c'était le
   harnais qui grepait un nom de log en clair, cassé par D-11. Baseline 15/0.
5. ~~**D-14**~~ — **fait** (voir §2p) : rejet journalisé des snapshots de taille
   différente, `ftruncate` conditionnel, `data_size` vérifié, scénario S8.
   Baseline 18/0.
6. ~~**D-12**~~ — **fait** (voir §2q) : HKDF-SHA256 deux labels, proto v3
   (remonté à **v4** par D-13, item 7 ci-dessous — c'est v4 qu'il faut monter).
7. ~~**D-13 A+E**~~ — **faits** (voir §2r) : PBKDF2-HMAC-SHA256(600 000) au
   `cdsm_init`, le token ne vérifie plus rien directement, proto **v4**.
   ⚠️ Monter tous les nœuds du cluster en v4 d'un coup (v3 → rejet handshake).
   ~~**Limite de débit du handshake**~~ — **faite** (voir §2z).
   ~~**Reste de D-13 : forward secrecy et séparation de domaine**~~ —
   **faits en v6** (voir §2aa et `DESIGN_PROTO_V6.md`) : arbre HKDF à trois
   sous-clés, handshake ECDHE-PSK X25519, snapshots chiffrés par session,
   montée coordonnée v5 → v6. ~~**Argon2id**~~ — **fait en v7** (§2ab).
   Les fermetures ultérieures (mTLS/identité par nœud, relecture formelle)
   sont hors D-13.
8. ~~**Restes de la review (relecture de septembre)**~~ — **traités** (voir §2s) :
   - **8a.** ~~`cdsm_shm_lock()` : retour ignoré aux 4 points d'appel
     (`refresh_shm.c` copie snapshot entrant, `refresh_dsm.c` CRC + copie
     avant broadcast, `jetons.c` flush)~~ — **fait, sans oracle runtime** : les
     4 points d'appel honorent le `-1`, chacun avec la réaction dictée par son
     rôle. Résidu documenté : l'epoch reste adoptée avant la copie dans
     `refresh_shm.c` (rollback refusé à dessein).
   - **8b.** ~~`cdsm_init` mémorise les pointeurs `token`/`cidr` de l'appelant
     sans copie~~ — **fait, sans oracle runtime** : `strdup` à l'init, libérées
     au cleanup. Pas de `free` des globales : les tests y affectent des
     littéraux, d'où les pointeurs de propriété séparés.
   - **8c.** ~~Listener jeton : bind `INADDR_ANY`~~ — **fait, avec oracle et
     contre-preuve** : `open_token_listener()` bind l'IP locale du CIDR et
     réessaie. Sonde `probe_single_bind` étendue au port+2 dans S7 ; rejouer
     `INADDR_ANY` rend exactement 1 FAIL sur port+2, port+1 restant vert.
   Baseline : `-Werror` 0 warning, `make check` **5/0**, S7 **3/0**. Au
   passage, **S8 était instable ~1 fois sur 3, déjà sur HEAD** (mesuré 8 OK/4 KO
   corrigé contre 2 OK/2 KO sur HEAD) — **depuis clos** : le scénario attend
   désormais l'événement au lieu de dormir 3 s (6 OK/0 KO, contre-preuve
   faite) — voir §2s.
9. ~~**Faire devenir le heap-UAF de S3.1 un oracle**~~ — **fait** (voir §3) :
   pile capturée sur `d8c4fef`, cause = R-14 (`min_ip` après `WRUNLOCK`),
   33 runs ASan propres après correction. Script `run_asan_loop.sh`.
10. **Observer le pipeline GitLab réel** — **observé le 2026-12-11** : 271
    (`5f4d1d4`), 272 (`164c703`) et 273 (`b1bb44e`) sont **failed** ;
    `build-job` échoue en `runner_system_failure` avant tout job (docker
    `192.168.0.183:2375` non joignable), tous les jobs de test sont **skipped**.
    Scripts validés localement/clone frais. Prochain geste : réparer le démon
    Docker du runner, puis relancer.
11. ~~**Job CI sous ASan**~~ — **fait** (§2x) : `ci/asan.sh` + job dédié
    (`test_peers_race` est un oracle fort sous ASan) ; TSan ajouté dans le même
    lot, six courses fermées (R-31 à R-34), 9/0 sous les deux sanitizers.
12. ~~**Exercer `make install` quelque part**~~ — **fait** (§2x) :
    `ci/install_check.sh` + job `install-check-job`, `DESTDIR` temporaire,
    `pkg-config` avec les deux formes d'inclusion, compilation et exécution des
    deux consommateurs — RC=0 dans l'arbre et en clone frais.
13. **F-1 — projet bash à variables cluster** (voir §8) : **arbitrage rendu
    le 2026-12-14** (`DESIGN_F1.md` §11). Choix figés : agent **système
    partagé** par machine/cluster (socket 0660 `/run/cbash`, groupe autorisé
    `cdsm`, `SO_PEERCRED`/`SO_PEERGROUPS`, systemd socket activation ;
    plusieurs uid sur la même machine partagent le cluster), LWW par clé
    avec hook de merge dans la lib, sérialisation complète avec budget 1 Mio,
    builtin chargeable puis clone patché. **M0 et M1 terminés dans
    `cdsm/cbash`** : libvars, agent/RPC, builtin, deux shells, hook de merge
    `libcdsm`, convergence multi-nœuds, puis M2 cœur (barrière reprise
    `max_seen`, SIGKILL, binaire, builtins étendus) — 367 + 64 + 11 + 17
    assertions, ASan/UBSan propres. **Prochain jalon M3** : packaging/systemd
    multi-uid, `SUBSCRIBE/NOTIFY`, GC des tombes, CI cbash. Point à trancher en
    M2 :
    réinitialisation de `max_seen` au redémarrage de l'agent. Restent, hors
    blocage : mTLS/identité par nœud, relecture du handshake maison.
14. ~~**Findings P2 R-10 à R-23**~~ — **faits** (voir §2v) : écho de
    broadcast, header LE explicite, nom de segment sans token, CIDR strict,
    pointeurs sous verrou, OOM `strdup`, logs durcis/rotationnés, init sans
    fuite, `FD_CLOEXEC`, `sample.c` verrouillé. Restent les limites assumées :
    payload SHM non sérialisé (endianness/layout identiques requis) et
    migration des anciens noms de segment.
15. ~~**Quick wins + fuzzing R-24 à R-30**~~ — **faits** (voir §2w) : tri IP
    numérique, AAD GCM (proto v5), `perror` → `Log`, backoff de jeton,
    compteurs d'observabilité, harnais de fuzzing (194k runs sans crash),
    scénarios netns S9 (client muet), S10 (mort du détenteur) et écho R-10
    (25/0). Prochaine priorité : ASan en boucle sur S3.1 et pipeline CI, puis
    diffs/fragmentation et F-1.

---

## 7. Comment reprendre

Le flux de build est **out-of-tree** (le flux in-tree de la 1re session casse
avec « source directory already configured ») :

```sh
cd /home/brunets/BUILD/CDSM/libcdsm
make clean-build 2>/dev/null      # repartir de zéro si build/ existe
./autoregenere.sh                 # autoreconf + configure + make dans build/
cd build && make check            # 20 PASS / 0 FAIL attendu
cd tests/netns && ./run_tests.sh  # 25 PASS / 0 FAIL attendu (netns ou loopback)
cd /home/brunets/BUILD/CDSM/libcdsm
./ci/asan.sh                      # ASan+UBSan, 20/0 attendu
./ci/tsan.sh                      # TSan (clang), 20/0 sans rapport
./ci/coverage.sh                  # gcov unitaires + loopback, 81,3 % attendu
./ci/install_check.sh             # make install + pkg-config, RC=0 attendu
```

Si `configure` râle (« source directory already configured »), c'est qu'un
`config.status` traîne à la racine : `make distclean` à la racine, puis relancer.

Sous sanitizer (lab netns complet) :

```sh
S=/home/brunets/BUILD/CDSM/libcdsm
LIBSRC=$(ls $S/src/*.c | grep -vE "sample|cdsm_view|cdsm_node")
gcc -g -O1 -fsanitize=address,undefined -DHAVE_CONFIG_H -I$S/build \
    -I$S/include -I$S/src -o /tmp/cdsm_lab_asan \
    $S/tests/netns/cdsm_lab.c $LIBSRC -lssl -lcrypto -lz -lpthread
cd $S/build/tests/netns && CDSM_LAB_BIN=/tmp/cdsm_lab_asan ./run_tests.sh
```

(Compiler `cdsm_lab.c` et `conn_probe.c` séparément : les deux définissent `main`.)

Pour prouver qu'un test détecte son défaut :

```sh
cp -r src /tmp/avant/src        # revoquer le correctif dans la copie
gcc -O2 -fPIC -shared -o /tmp/avant/lib/libcdsm.so.1.0.0 ... -lcrypto -lz -lpthread
cd build/tests/netns && CDSM_LAB_LIBDIR=/tmp/avant/lib ./run_tests.sh
```

**Docs périmées du dépôt** : `ANALYSE_LIBCDSM.md` et `AUDIT_LIBCDSM.md` contiennent
des affirmations fausses sur le code actuel (AES-CBC alors que c'est GCM,
`LICENSE` manquant alors qu'il existe). Ne pas s'y fier sans relecture.
**Corrigé le 2026-10-08** : le bloc « Handshake de découverte » de
`include/cdsm_proto.h` décrivait encore `SHA256(nonce||token)` ; il porte
désormais sur le secret étiré (§2a).

**`README.md` : aligné sur v4 le 2026-10-08** (il était en retard de deux
crans : `SHA256(nonce||token)` sur trois lignes, `HMAC(clé = token)`,
`CDSM_PROTO_VERSION` annoncé à **1**, `shm_sem` présenté comme le verrou,
`open_ips` comme la table des pairs, « remplacer par HMAC » en évolution future,
quick start lançant deux nœuds du même cluster sur la même machine — refusé par
le pré-vol). Tout cela est corrigé. **Ce qui reste vrai et vérifié depuis :**
les sections `ANALYSE_LIBCDSM.md` / `AUDIT_LIBCDSM.md` décrivent l'architecture
d'avant (AES-CBC, trio de tableaux) — ne pas s'y fier.

**Gap d'installation corrigé le 2026-10-08** : `libcdsm.h` inclut ses voisins en
`<cdsm_shm.h>` (chevrons) alors que les en-têtes sont posés dans
`$(includedir)/cdsm/` — `libcdsm.pc` ne publiait que `-I$(includedir)`, si bien
qu'**aucune** forme d'inclusion ne se résolvait avec les seuls drapeaux
pkg-config (vérifié à la compilation : `fatal error: cdsm_shm.h : Aucun fichier
ou dossier de ce nom`). `Cflags` publie maintenant les deux chemins
(`-I${includedir} -I${includedir}/cdsm`). Vérifié par `make install` dans un
prefix temporaire, `pkg-config --validate`, puis compilation **et édition de
lien** des deux formes (`<libcdsm.h>` et `<cdsm/libcdsm.h>`). Le point était
resté ouvert depuis la bascule autotools de l'industrialisation (§2j) sans
qu'aucun test ne le couvre. **Depuis le 2026-12-11**, `make install` est exercé
par `ci/install_check.sh` et le job `install-check-job` (§2x) : les deux formes
d'inclusion sont compilées **et exécutées**, c'est désormais un oracle CI, pas
une vérification manuelle.

**Leçon de process (session 5)** : `3187e9a` (D-13 A+E, proto v4) a été commité
**sans** mise à jour du présent document, qui annonçait encore v3 et D-13 à
faire. Un correctif qui change le protocole laisse le doc de reprise **faux**
pour la session suivante : la règle est `§2x + table des commits + §3 + §6`
dans le **même** commit que le correctif.

Rappel d'hygiène : distinguer dans les rapports ce qui est **vérifié par
exécution** de ce qui est **lu dans le code**. Plusieurs assertions de ces
sessions ont dû être corrigées après coup (D-6 « casse le processus en cours »,
une comparaison `version=40` traitée comme un entier, un `grep -c || echo 0`
qui produisait `"0\n0"`, un scénario qui passait sur des processus morts).

**Oracles de test hors dépôt (D-5, à `/tmp/opencode/d5/`)** — non versionnés,
perdus lors d'un redémarrage de poste puis recréés. `feasabilite.c` (robust
mutex → `EOWNERDEAD` après `kill -9`), `hold_lock.c` + `inner.sh` +
`repro.sh <LIBDIR>` (scénario D-5 complet, contre-preuve par lib alternative),
`semval.c`, `probe2.c`. ⚠️ L'assertion de `repro.sh` portait sur `EOWNERDEAD`
(mécanisme) au lieu du résultat (P2 démarre) — à corriger avant d'y croire.

⚠️ **Piège d'hygiène rencontré sur ce scénario** : `sem_open` et les
segments sont **globaux à la machine**. Nettoyer `/dev/shm` *avant* l'`unshare`
ne sert à rien (le namespace a son propre `/dev/shm`) et nettoyer *dedans*
échoue si les fichiers appartiennent à `root` alors que l'uid est remappé. La
solution qui marche : un **token unique par run**, plus un nettoyage sur
l'hôte avant l'`unshare`. Sans cela, un sémaphore resté à 0 d'un run précédent
fait échouer le harnais de façon trompeuse — c'est ce qui a coûté le plus de
temps sur cette session.

---

## 8. Vision — le projet bash à variables cluster (F-1)

Cap fixé le 2026-10-06 : intégrer libcdsm dans un **clone de bash** pour
proposer des **variables partagées entre bash de machines différentes** sur un
même segment réseau. La lib fournit la couche SHM + réseau + élection de
jeton ; le shell ajoute la couche variables. C'est l'objectif à moyen terme
qui reclasse les priorités du catalogue.

> **Arbitrage F-1 (2026-12-14, complété multi-uid)** : décisions figées dans
> `DESIGN_F1.md` §11 — agent **système partagé** par machine/cluster (socket
> 0660 `/run/cbash`, groupe autorisé `cdsm`, `SO_PEERCRED` + `SO_PEERGROUPS`,
> démarrage systemd socket activation ; plusieurs uid partagent le cluster),
> LWW par clé `(Lamport, origine)` + hook de merge dans la lib, sérialisation
> complète avec budget 1 Mio, builtin chargeable d'abord, clone patché
> ensuite, `shared_export` local + exporté, conflits LWW loggés/`shared_status`,
> état volatil, `bash-devel` système, sous-shells héritent et propagent.
> **M0 et M1 terminés dans `cdsm/cbash`** : libvars + agent/RPC + builtin +
> test deux shells, puis hook de merge `cdsm_set_merge_fn` dans `libcdsm` et
> convergence multi-nœuds, puis M2 cœur (barrière reprise `max_seen`, SIGKILL,
> binaire, builtins étendus ; 367/64/11/17 assertions). Prochain jalon M3 :
> packaging/systemd multi-uid, `SUBSCRIBE/NOTIFY`, GC des tombes, CI cbash.
> **Dépôt d'implémentation : `cdsm/cbash`** (squelette initial local du
> 2026-12-14, licence GPLv3, copie de `DESIGN_F1.md` dans `docs/`). `libcdsm`
> reste MIT et ne porte que le hook de merge (M1).

### Les trois gaps architecturaux à fermer d'abord (vérifiés dans le code)

1. **Un seul processus par machine et par cluster — le bloquant n°1.**
   - Le pré-vol de `cdsm_init` exige les ports `base/base+1/base+2` libres :
     un second bash sur la même machine (même couple token/port) est éjecté
     avant même de mapper le segment.
   - `cdsm_cleanup` fait `shm_unlink` : un shell qui meurt supprime le **nom**
     du segment. Les mappings existants survivent (sémantique POSIX), mais un
     nouveau `cdsm_init` recrée un segment neuf remis à zéro → divergence
     avec les voisins encore en place.
   - Deux directions possibles :
     - **modèle agent** : un démon `cdsm-agent` par machine détient le segment
       et les ports ; les bash lui parlent en local (socket unix). Le clone
       n'embarque qu'un client. C'est ce qui colle le mieux à un shell dont
       les sessions naissent et meurent en permanence.
     - ou **API d'attach multi-processus** dans la lib : compteur de
       références dans l'en-tête D-5 (les champs `reserved` sont là pour ça),
       et `shm_unlink` seulement quand le compteur tombe à zéro.

2. **Last-writer-wins sur le blob entier.** La diffusion pousse le segment
   **entier** : `export FOO=1` sur un nœud et `BAR=2` sur l'autre en même
   temps → le broadcast du détenteur du jeton écrase la table du voisin. Pour
   des variables, ça plaide pour une **table TLV avec merge par variable**
   (`name\0 value\0` + flags + version/horodatage par entrée) plutôt qu'un
   blob opaque. Ou alors on assume « dernier écrivain gagne » et on le
   documente — mais dans un shell, ça surprend.

3. **Taille fixe = budget à définir.** Le segment est réservé au `cdsm_init` ;
   la table de variables a besoin d'un plafond (64 Ko ? 1 Mo ?) et d'un refus
   propre à l'écriture quand ça déborde. D-14 (`63687f7`) rend les désaccords
   de taille entre nœuds visibles au log — bon garde-fou pour cet objet.

### Chemin d'intégration bash (ordre proposé)

1. **Loadable builtin** (`enable -f sharedvars.so`, commande `shared_export
   FOO=bar`) : banc d'essai sans fork de bash, valide la lib de bout en bout
   (init, table TLV, merge, cleanup) avant de toucher l'interpréteur.
2. **Clone patché** : attribut cluster `declare -c FOO` branché dans
   `bind_variable()`, resynchronisation depuis le segment sur
   `PROMPT_COMMAND`. Les variables partagées deviennent alors de simples
   variables pour l'utilisateur.

### Effet sur le catalogue

- **D-13** (handshake = oracle de brute-force hors-ligne) devient une
  sécurité sérieuse, plus une curiosité : de vrais shells manipuleront de
  vrais tokens sur de vrais LAN. **A+E faits** (§2r) : le dictionnaire hors-ligne
  coûte désormais un PBKDF2 par candidat. Ce qui reste (limite de débit, secret
  transitoire, séparation de domaine) doit être fermé **avant tout déploiement
  public**.
- **F-1** (multi-processus / agent) est la prochaine grande fonctionnalité
  de la lib, à ouvrir une fois le catalogue de sécurité fermé.

> **Décision interface cbash (2026-12-15)** : le projet ne propose **que le
> shell `cbash`** (bash 5.3.15 patché) ; le chargement du builtin dans un bash
> standard est abandonné (helper `cbash.bash` retiré, `shared_sync` et
> `shared_get` supprimés). `cbash` charge automatiquement `sharedvars.so` au
> démarrage (`$CBASH_BUILTIN` puis `/usr/local/lib`, `/usr/lib64`, `/usr/lib`),
> synchronise automatiquement avant chaque prompt et avant chaque commande de
> haut niveau non interactive (script/stdin/`-c`), propage les affectations
> `declare -C` et `unset` par hook, et retire localement les variables dont la
> tombe distante arrive. Commandes restantes : `shared_export`,
> `shared_unset`, `shared_status`, `shared_list`. `check-m4` passe à **25
> assertions** ; tests `check_builtin` bash standard supprimés ; socket
> activation testée en RPC Python ; RPM `cbash` inclut désormais le binaire
> `/usr/bin/cbash` et le `sharedvars.so` compilé contre les en-têtes patchés.
> Pipelines et commits à vérifier après push (voir `cbash/README.md`).

> **Chantier V1 publique/stable — lot 1 (2026-12-15)** : durcissement
> confiance/tests. `/etc/cbash/<cluster>.env` passe en `0600 root:root` et le
> répertoire en `0750 root:root` (vérifié avec `systemd-run -p User=nobody -p
> EnvironmentFile=...` : systemd lit le fichier root-only avant le drop et
> passe la variable ; les membres du groupe `cdsm` ne lisent plus le token).
> Ajout `tests/test_auth.py` (`make check-auth`, 8 assertions, root+setpriv :
> agent uid `nobody`, client root accepté via groupe autorisé / refusé hors
> groupe) intégré au job `integration-job`. Ajout `make check-asan-agent`
> (agent + libvars compilés ASan/UBSan : `test_agent` 64 + `test_transport`
> 18) intégré à `unit-test-job`. `test_transport` passe à 18 assertions avec
> scénario de remise à zéro (arrêt propre des deux agents, sockets/SHM
> retirés, redémarrage, tables vides). Procédure de reset des tombes
> documentée dans `docs/INSTALL.md` §5 (fermer les shells, arrêter tous les
> agents, redémarrer, vérifier `shared_status`). Docs/packaging mis à jour.

> **Chantier V1 publique/stable — lot 1b (2026-12-15)** : `bash/build_patched.sh`
> produit aussi `sharedvars-bash53-asan.so` (`M4_SHAREDVARS_ASAN`) compilé
> avec `libvars/vars.c` + `libvars/client.c` + `builtin/sharedvars.c` sous
> ASan/UBSan ; `make check-asan-m4` rejoue les 25 assertions M4 avec
> `LD_PRELOAD` libasan (`detect_leaks=0`, shell bash non instrumenté) et est
> ajouté au job `m4-bash-patch-job`. Validation locale : build complet via
> `build_patched.sh` + `check-asan-m4` PASS 25 assertions.

> **Chantier V1 publique/stable — lot 2 (2026-12-15)** : reset LWW / purge des
> tombes sans arrêt des agents. Format filaire `libvars` **v2** (`CBV2`,
> en-tête 48 o) avec marqueur `(reset_version, reset_origin)` ; au merge, le
> marqueur le plus grand (version puis origine) remplace la table perdante et
> les vieilles entrées/tombes ne peuvent plus ressusciter ; `max_seen` reste
> monotone. API `cbash_vars_reset()` / `cbash_vars_reset_version()`. RPC
> `CBASH_RPC_RESET` (7) + client `cbash_rpc_reset()`, handler agent, builtin
> `shared_reset --yes` (confirmation obligatoire) chargé automatiquement (5e
> builtin dans le patch bash). `do_sync` retire désormais les variables
> locales `C` absentes de la table de l'agent, donc un shell ouvert se nettoie
> au sync suivant après un reset distant. Tests : `test_vars` **404**
> assertions (dont reset, resets concurrents, rejet format), `test_agent` **73**
> (RESET + budget 100), `test_transport` **22** (reset propagé en ligne +
> écriture post-reset + reset par arrêt/redémarrage), `test_m4` **31**
> (`shared_reset --yes`, refus sans `--yes`, purge locale/distante, nettoyage
> d'un shell ouvert). Docs/README/INSTALL/M4_PLAN/complétion mis à jour.

> **Chantier V1 publique/stable — lot 3 (2026-12-15)** : GC automatique des
> tombes. Format filaire `libvars` **v3** (`CBV3`, en-tête 48 o, entrée 40 o)
> avec timestamp Unix `deleted_at` par tombe ; API `cbash_vars_del_at()` et
> `cbash_vars_gc(v, now, ttl, &purged)` (purge `deleted_at + ttl <= now`, sans
> toucher `max_seen` ni le marqueur de reset). Agent : variables
> `CBASH_TOMBSTONE_TTL_S` (défaut 604800 s = 7 jours) et
> `CBASH_GC_INTERVAL_S` (défaut 60 s, 0 désactive), passe périodique sous
> verrou SHM+table avec écriture SHM et log ; avertissement documenté sur les
> nœuds hors ligne plus longtemps que le TTL. Tests : `test_vars` **426**
> assertions (GC TTL, timestamp, validation wire), `test_agent` **90**
> (GC agent avec intervalle 1 s/TTL 0, `max_seen` inchangé), `test_transport`
> 22, `check-m4`/`check-asan-m4` 31 inchangés. Docs/README/env example mis à
> jour. Reste pour la V1 : SUBSCRIBE/NOTIFY et packaging générique/statique.

> **Chantier V1 publique/stable — lot 4 (2026-12-15)** : `SUBSCRIBE`/`NOTIFY`.
> RPC `CBASH_RPC_SUBSCRIBE` (8) / `CBASH_RPC_NOTIFY` (9), client
> `cbash_rpc_subscribe()`. L'agent accepte les abonnements persistants dans un
> thread dédié (pipe de réveil non bloquant), maintient `revision` incrémentée
> sur SET/DEL/RESET local, merge distant changé et GC ; chaque changement
> diffuse `NOTIFY` (révision) aux abonnés. Le builtin cbash garde un
> abonnement persistant par processus shell (fermé/recréé si fork/parent
> différent), draine les notifications non bloquantes et ne refait un `LIST`
> qu'à la première sync, après notification, ou après reconnexion (repli pull
> si abonnement impossible) ; `shared_reset --yes` force toujours un sync
> complet. Tests : `test_agent` **99** assertions (SUBSCRIBE + NOTIFY après
> SET), `test_transport` **25** (NOTIFY reçu sur B après merge distant),
> `test_vars` 426, `check-m4`/`check-asan-m4` 31, `check-asan-agent` 99/25,
> `check-auth` 8. Docs/README/agent/M4_PLAN mis à jour. Reste avant V1
> publique : packaging générique/statique et scénario systemd complet sur cible.

> **Chantier V1 publique/stable — lot 5 (2026-12-15)** : RPM portables.
> `ci/build_portable_rpm.sh` construit le RPM dans un conteneur Debian 11
> (glibc 2.31) lancé via le socket Docker du runner, sans bind mount (source et
> RPM via stdin/stdout). OpenSSL 3.5.4 et zlib 1.3.1 sont compilés statiques
> avec `-fPIC` dans `/opt/cdsm-static` ; `rpmbuild -bb --nodeps` avec payload
> gzip (`%define _binary_payload w6.gzdio`). Portabilité corrigée pour
> glibc 2.31 : `AC_SEARCH_LIBS(pthread_create, pthread)`,
> `AC_SEARCH_LIBS(shm_open, rt)`, `libcdsm_la_LIBADD` ajoute `-lpthread -lrt`.
> Validation locale : `libcdsm-1.0.0-1.x86_64.rpm` (2,6 Mo) sans dépendance
> libssl/libcrypto/libz, symboles GLIBC max 2.25 ; `cbash-0.1.0-1.x86_64.rpm`
> (785 Ko) dépend de libcdsm>=1.0.0, libc/libdl/libpthread/libtinfo.so.6,
> symboles GLIBC max 2.27, payload gzip. Jobs `rpm-job` des deux `.gitlab-ci.yml`
> passent sur `build_portable_rpm.sh` ; docs précisent glibc ≥ 2.31 et
> recommandent l'installation depuis les sources pour les versions antérieures
> ou libc non-glibc. `ci/build_rpm.sh` reste le build natif Fedora local.

> **Correctif CI portable (2026-12-15)** : les `rpm-job` 747/752 sont restés
> silencieux >20 min (builds imbriqués concurrents sur runner2, sorties
> redirigées). Scripts `ci/build_portable_rpm.sh` durcis : logs d'étapes
> `[portable] ...`, timeouts `apt`/`curl`, `JOBS=4` par défaut (surchargeable,
> transmis au conteneur et respecté par bash/build_patched via `JOBS` env),
> nom de conteneur + `trap cleanup EXIT INT TERM` (`docker rm -f`), et
> `DEBIAN_FRONTEND=noninteractive`. `cbash.spec` utilise
> `JOBS="${JOBS:-macro}"`.

> **Correctif CI portable 2 (2026-12-15)** : jobs 759/764 bloqués >15 min
> dans `apt-get install` (conteneur sans `DEBIAN_FRONTEND` côté libcdsm et
> tarball source non consommé sur stdin avant apt). Scripts corrigés : lecture
> / extraction du tarball source en premier, `DEBIAN_FRONTEND=noninteractive`,
> `ForceIPv4`, timeouts globaux `timeout 240/480` sur apt, `Acquire::*Timeout=20`,
> logs `apt deps ok` / `source extraite`.

> **Correctif CI portable 3 (2026-12-15)** : l'APT du conteneur imbriqué
> dépassait systématiquement le timeout sur la VM runner (exit 124). Nouvelle
> approche sans APT : image `buildpack-deps:bullseye` (Debian 11 / glibc 2.31,
> gcc/make/curl/perl/curses inclus), compilation OpenSSL 3.5.4 + zlib 1.3.1
> statiques et du projet dans le conteneur, staging extrait par stdout, puis
> `rpmbuild -bb --nodeps --define portable_stage=...` sur l'hôte (buildenv
> Fedora). `libcdsm.spec` et `cbash.spec` ont une branche `%if
> 0%{?portable_stage:1}` qui installe le staging. `bash/build_patched.sh`
> supporte `BASH_TARBALL_ONLY=1` (tarball GNU sans git/bison) et `SKIP_ASAN=1`
> pour le build portable. Validation locale : libcdsm 2,7 Mo et cbash 776 Ko,
> payload gzip, deps inchangées (libc/libpthread/librt ; libcdsm>=1.0.0,
> libdl, libpthread, libtinfo.so.6), `cbash --version` OK.

> **Release v1.0.0 + RPM signés (2026-12-17)** : `cbash` passe en **1.0.0**
> (`VERSION`, `CBASH_VERSION` du patch, spec, tests/docs). Une clé de signature
> dédiée `Cloud4t0r RPM Signing <superbezo@gmail.com>` (RSA 4096, expire
> 2029-12-31, empreinte `96212C2ED364CDF09CDD09CAFF491709126ABD7C`) a été
> créée ; clé publique dans `packaging/RPM-GPG-KEY-cloud4t0r.asc` (commitée
> dans les deux dépôts et installée par le RPM libcdsm dans
> `/usr/share/keyrings/`), sauvegarde locale privée `0600` hors dépôt
> `/home/brunets/RPM-GPG-CDSM-RELEASE.private`. Clé privée stockée uniquement
> dans les variables CI GitLab protégées/masquées `RPM_GPG_PRIVATE_KEY` +
> `RPM_GPG_KEY_ID` (projets 1 et 4), tags `v*` protégés. `ci/sign_rpm.sh`
> importe la clé dans un GNUPGHOME temporaire, signe avec `rpmsign --addsign`
> et vérifie avec `rpmkeys --checksig` ; appelé par `ci/build_portable_rpm.sh`
> et `ci/build_rpm.sh` si clé présente ou sur main/tag CI. Validation locale :
> `cbash-1.0.0-1.x86_64.rpm` et `libcdsm-1.0.0-1.x86_64.rpm` signés
> (RSA/SHA512), `rpmkeys --checksig` OK, `cbash --version` -> `cbash
> 1.0.0@cloud4t0r`, `test_m4` 31 assertions PASS sur le binaire extrait du RPM.
> Docs ajoutent empreinte/import clé/check signatures.

> **Incident release (2026-12-17)** : le job tag `cbash` v1.0.0 a échoué au
> téléchargement de `bash-5.3.tar.gz` depuis `ftp.gnu.org` et
> `ftpmirror.gnu.org` (timeouts réseau, gnu.org injoignable aussi depuis le
> poste). Aucun problème de build/signature. `cbash/bash/build_patched.sh`
> tente désormais les miroirs GNU de repli (FAU, IBCP, Dogado, NLUUG) avec
> `--connect-timeout 8` pour l'archive et les patchs, surchargeable via
> `BASH_TARBALLS` / `PATCH_BASES`. Test local complet OK (bash 5.3.15 patché,
> `cbash 1.0.0@cloud4t0r`). Le tag `cbash` `v1.0.0` est déplacé sur ce correctif
> CI puis pipeline tag relancé.

> **Matrice release v1.0.0 (2026-12-17)** : tests d'installation en conteneurs.
> - **RPM** : Fedora 44 (glibc 2.43) et Rocky Linux 9.9 (glibc 2.34) —
>   `rpmkeys --checksig` OK, `dnf install` OK, `cbash --version` ->
>   `cbash 1.0.0@cloud4t0r`, smoke `shared_export`/`shared_list`/`shared_status`
>   OK. Défaut trouvé : le RPM cbash construit sur Debian 11 exigeait
>   `libtinfo.so.6(NCURSES6_TINFO_5.0.19991023)(64bit)`, fourni par Debian mais
>   absent des ncurses RPM (RHEL/Rocky/Fedora) -> `dnf` refusait l'installation.
>   Correctif : `bash/build_patched.sh` accepte `BASH_TERMCAP_LIB` et
>   `ci/build_portable_rpm.sh` lie statiquement
>   `/usr/lib/x86_64-linux-gnu/libtinfo.a` (plus de dépendance `libtinfo.so.6`
>   ni de warning de version au chargement). RPM cbash reconstruit et republié.
> - **Sources** : Debian 10 (glibc 2.28), Debian 11 (glibc 2.31), Ubuntu 22.04
>   (glibc 2.35) avec OpenSSL 3.5.4 statique (dépôts buster/bullseye sur
>   archive.debian.org) — `make check` 426 assertions, `make check-m4` 31
>   assertions, `make install` + smoke OK. Défauts trouvés et corrigés :
>   `configure.ac` exigeait `AC_PREREQ([2.72])` (Debian 10/11 ont autoconf
>   2.69) -> abaissé à 2.69 ; `cbash/Makefile` n'utilisait pas `$(LDFLAGS)`
>   (OpenSSL dans `/opt/openssl` introuvable) -> ajouté à `CDSM_LIBS` ;
>   `builtin/sharedvars.c` cast `(char *)value` pour les en-têtes bash 5.1/5.0
>   de Debian (`bind_variable` attend `char *`) ; recette OpenSSL 3.5.4
>   documentée dans `libcdsm/INSTALL.md` et `cbash/docs/INSTALL.md`.
> - Tags `v1.0.0` (libcdsm et cbash) réalignés sur les commits de correctifs ;
>   releases GitLab mises à jour.
> **Correctif fallback miroirs (2026-12-17)** : l'échec du pipeline main
> `cbash` 359 (`m4-bash-patch-job`, `rpm-job`) venait de `curl` sans `-L` :
> quand `ftp.gnu.org` échouait, le repli `ftpmirror.gnu.org` renvoyait un 302
> (corps HTML), `curl -f` sortait 0 et le fichier invalide partait dans
> `patch`/`tar`. `fetch_first` utilise désormais `curl -fsSL` et exige un
> fichier non vide. Pipeline main/tag revérifiés après correctif.

> **Miroir PR GitHub -> MR GitLab (2026-12-17)** : `ci/github_sync.py prs`
> ajouté (même script dans libcdsm et cbash), exécuté toutes les 15 min avec
> `issues` dans `github-issues-sync-job` (GIT_DEPTH=0 pour les fetchs/pushs de
> branches). Fonctionnement : poll des PR GitHub (`state=all`), fetch de
> `refs/pull/<n>/head` (y compris forks), push forcé vers la branche GitLab
> `github/pr-<n>`, création/reprise d'une MR vers la branche de base (fallback
> `main`) avec label `github-pr` et marqueur caché `<!-- github-sync-pr: {...} -->`
> (head_sha + état). Mises à jour du head PR = push forcé de la branche et maj
> du marqueur. État bidirectionnel (GitLab prioritaire en cas de conflit) :
> PR fermée/fusionnée ferme la MR avec note ; MR fermée/merge ferme la PR avec
> commentaire (commit de merge si MR mergée). Commentaires bidirectionnels :
> commentaires PR (`github-pr-comment`), revues (`github-pr-review`),
> commentaires de revue en ligne (`github-pr-review-comment`) importés en notes
> MR ; notes MR poussées en commentaires PR (`gitlab-mr-note`). Les
> notifications d'état utilisent `github-sync-state` / `gitlab-sync-state` pour
> éviter toute boucle. Testé localement : création MR, head update, commentaires
> les deux sens, revue, fermeture/réouverture des deux côtés, idempotence.

> **Release v1.0.1 (2026-12-22)** : bump `libcdsm` 1.0.1 (API/ABI/protocole
> inchanges ; packaging/documentation/outillage GitHub synchronises) et
> `cbash` 1.0.1 (`cbash --version` -> 1.0.1, install.sh + --uninstall,
> selection automatique de CBASH_SOCKET, messages multi-clusters, correctif
> CDSM_AGENT_SYNC_TIMEOUT_MS, banniere ASCII zero barre, miroir GitHub/PRs).
> Fichiers de notes `docs/releases/v1.0.1.md` dans les deux depots ; tags
> `v1.0.1` a creer/pousser pour reconstruire et publier les RPM signes.
>
> **Proto v8 / delta sync + couverture (2026-12-30)** : bump
> `CDSM_PROTO_VERSION` 7 -> 8 (payload interne prefixe par un octet de type :
> `0` plein `[0][SHM]`, `1` delta `[1][base_epoch u64][base_crc32 u32][nb u32]`
> + patchs `{offset,len,octets}` ; `include/cdsm_delta.h`, `src/cdsm_delta.c`).
> L'emetteur (`broadcast_shm_to_cluster`) envoie un delta seulement s'il est
> strictement plus petit qu'un plein, si tous les pairs ont recu la frame
> precedente et hors mode merge ; repli plein apres echec, plafond
> `CDSM_DELTA_MAX_STREAK` (8) ou delta trop gros. Le recepteur n'applique un
> delta que si le CRC32 local egale `base_crc32` (mode SHM simple seulement) ;
> sinon rejet trace, etat inchange. `cdsm_flush_pending_init` envoie un plein
> `[0][SHM]` ; capacite de decompression `orig_size + 1`, AAD/header externes
> inchanges ; compteurs `stat_delta_sent`/`stat_delta_recv`.
> Trois tests ajoutes : `test_delta` (encodage/application/rejets),
> `test_delta_send` (emission plein/delta/replis), `test_refresh_shm`
> (reception : plein, delta, rejets, D-14, sessions, merge, verrou, epochs) ;
> `ci/coverage.sh` + `ci/gcov_summary.py` ; job CI planifie `coverage-job`.
> Validation : `make check` **18/0**, ASan **18/0**, TSan **18/0** sans rapport,
> netns loopback **25/0**, couverture **80,6 %** (refresh_shm 84,1 %,
> refresh_dsm 80,8 %, cdsm_delta 100 %).

> **Fragmentation delta (proto v9, 2026-12-31/2027-01-01)** : au-delà de
> `CDSM_FRAG_CHUNK_SIZE` (64 Kio), `cdsm_prepare_fragments()` découpe le payload
> interne en fragments type 2 (`{index,total,total_len,offset,chunk}`),
> compressés/chiffrés chacun dans leur trame (nonce distinct, même AAD) par
> `cdsm_send_compressed_frame()` (partagé `refresh_dsm.c`/`jetons.c`).
> Réassemblage par IP source dans `refresh_shm.c` (1 slot par pair, 8 slots,
> abandon si epoch change, TTL 30 s, doublons ignorés). Tests `test_delta_frag`
> et `test_refresh_frag` (20 tests). Validation : `make check` 20/0, ASan 20/0,
> TSan 20/0, netns loopback 25/0, couverture 81,3 % (refresh_shm 86,4 %,
> refresh_dsm 82,1 %, cdsm_delta 100 %).

> **Release v1.0.3 (2027-01-01)** : bump `libcdsm` 1.0.3 (protocole v9 :
> fragmentation des snapshots/deltas au-delà de 64 Kio, payload interne de
> type 2, réassemblage par pair avec TTL 30 s ; API/ABI inchangées ;
> 20 tests, couverture 81,3 %). Notes `docs/releases/v1.0.3.md` ; tags
> `v1.0.3` (libcdsm et cbash 1.0.3, `Requires: libcdsm >= 1.0.3`).
