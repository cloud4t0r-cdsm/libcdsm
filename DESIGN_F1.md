# libcdsm — conception F-1 : variables bash partagées entre machines

**Statut : ARBITRÉ le 2026-12-14 ; M0–M4 livrés.** Décisions figées en §11.
Note d'interface (2026-12-15) : le projet ne propose que le shell `cbash`
(bash patché) ; le chargement du builtin dans un bash standard est abandonné,
et `shared_sync`/`shared_get` ne sont plus exposés (synchronisation et lecture
automatiques). Les sections historiques ci-dessous décrivent la conception
initiale.
**Implémentation : dépôt séparé `cdsm/cbash`** (copie de ce document dans
`cbash/docs/DESIGN_F1.md`).

Objectif F-1 (cap fixé le 2026-10-06) : intégrer libcdsm dans un **clone de
bash** pour offrir des **variables partagées entre des bash de machines
différentes** sur un même réseau. La lib fournit le transport (SHM + réseau +
élection de jeton) ; il faut ajouter la couche « variables ».

Ce document ne reprend pas la conception du transport : il traite les quatre
questions que le catalogue laissait ouvertes (§8 de `SESSION_CONTEXT`) et
propose des architectures concrètes.

---

## 1. Contraintes vérifiées dans le code actuel

| Contrainte | Réalité | Conséquence pour F-1 |
|---|---|---|
| **Un processus par machine et par cluster** | `cdsm_init` fait un pré-vol sur `port`, `port+1`, `port+2` (`src/libcdsm.c:163`) ; le segment est nommé par (secret, port) et **un seul processus** peut le créer | Un bash par machine ne peut pas être un nœud cdsm direct |
| **`cdsm_cleanup` fait `shm_unlink`** | `src/libcdsm.c:745` | Un shell qui meurt supprimerait le segment des autres shells de la machine |
| **Instance unique par processus** | `cdsm_current_instance`, un seul `cdsm_shm_info_t` | La lib n'est pas réentrante par processus |
| **Blob opaque, écrasement global** | `refresh_shm.c` applique le snapshot distant par `memcpy` sur `shm_ptr` ; `update_dsm` diffuse l'état entier | Deux écritures concurrentes sur des variables différentes se perdent |
| **Taille fixée à l'init** | `shm_size` réservé au `cdsm_init` ; `D-14` rejette un pair de taille différente | La table de variables doit tenir dans un budget fixe, refus propre au-delà |
| **Diffusion par le détenteur du jeton** | `update_dsm` appelle `wait_for_jeton()` puis diffuse si le CRC local a changé | Une écriture locale est propagée au tour de jeton (~100 ms), pas instantanément |
| **Sessions et élection en mémoire du processus** | `peers.c`, `sessions.c` (globaux) | Un nœud unique par machine doit rester vivant : un démon |
| **API publique** | `cdsm_init`, `cdsm_cleanup`, `cdsm_shm_lock/unlock`, `shm_ptr` | Une couche au-dessus peut posséder le payload |

Ces contraintes orientent fortement la réponse : **quelque chose doit rester
vivant sur la machine quand les shells meurent**, et **le merge doit se faire
avant l'écriture dans le segment**.

---

## 2. Décomposition

F-1 se découpe en quatre problèmes indépendants :

1. **P1 — multi-processus** : plusieurs bash sur une machine, un seul nœud
   cdsm. (agent vs attach vs hybride)
2. **P2 — modèle de données et merge** : des variables nommées, modifiées
   concurremment, sans écrasement global. (LWW par clé vs journal d'opérations
   vs autorité centrale)
3. **P3 — taille** : table variable dans un segment fixe. (allocateur interne
   vs sérialisation complète, budget, compaction, ENOSPC)
4. **P4 — intégration bash** : comment l'utilisateur écrit et lit. (builtin
   chargeable vs clone patché vs helper)

Chaque choix peut être tranché séparément, sauf P1/P2 qui sont liés par
l'endroit où le merge s'exécute.

---

## 3. P1 — plusieurs bash sur une machine

### Option A — **Agent par machine** (recommandée)

Un démon `cdsm-agent` par couple (machine, cluster) détient le segment, les
ports et les threads réseau. Les shells lui parlent en **socket Unix** local.

```
bash A ─┐
bash B ─┼─ socket Unix ─► cdsm-agent ─► libcdsm ─► LAN
bash C ─┘                 (1 par machine)
```

- **Avantages** : aucune modification du cœur de la lib (un seul
  `cdsm_init`) ; les shells naissent et meurent sans perturber le cluster ;
  `shm_unlink` n'arrive qu'à l'arrêt de l'agent ; l'agent peut fusionner les
  écritures avant de toucher au segment ; supervision simple
  (`systemd --user` ou lancement à la demande) ; un seul processus à
  instrumenter pour la sécurité.
- **Inconvénients** : un binaire de plus à empaqueter ; aller-retour local par
  écriture (µs, négligeable devant le réseau) ; l'agent doit être lancé (à la
  demande par le builtin, ou par systemd).
- **Cas limites** : agent mort = plus de variables partagées sur la machine
  jusqu'au redémarrage ; le relancer recrée un segment neuf (l'état est
  repoussé par les pairs via `pending_init`).

### Option B — **API d'attach multi-processus dans la lib**

Le premier processus crée le segment et les threads ; les suivants
`cdsm_attach()` le mappent, incrémentent un compteur de références dans
l'en-tête, et écrivent directement sous le mutex robuste. Le propriétaire
diffuse ; `shm_unlink` au dernier détach.

- **Avantages** : latence mémoire, pas de démon, pas de protocole local.
- **Inconvénients** : il faut **déplacer l'état réseau** (pairs, sessions,
  jeton) dans le segment ou élire un propriétaire ; gérer la **succession**
  quand le propriétaire (un shell interactif) meurt ; le compteur de
  références doit résister aux `kill -9` (robust mutex, PID + lease) ;
  refonte lourde de `libcdsm.c`, `peers.c`, `sessions.c`.
- **Verdict** : séduisant sur le papier, mais c'est un chantier de la taille
  de F-1 à lui seul, et le profil d'usage (shells éphémères) est exactement
  celui qui multiplie les successions.

### Option C — **Propriétaire embarqué auto-promu**

Le premier shell démarre les threads dans son propre processus ; les suivants
s'attachent ; à la mort du propriétaire, un autre est élu et démarre les
threads. C'est B avec élection.

- **Verdict** : même complexité que B, plus une élection à écrire. À écarter
  pour une v1.

### Option D — **Un nœud cdsm par shell, clusters distincts**

Chaque shell avec un port différent et un token dérivé : pas de partage réel
entre shells de la même machine (ils formeraient des clusters différents).
**Ne répond pas au besoin.**

### Recommandation P1

**Agent (option A).** C'est la seule option qui ne demande presque rien au
cœur de la lib et qui correspond au cycle de vie des shells. L'agent est un
nœud cdsm ordinaire ; le multi-processus est résolu par le système
d'exploitation (socket Unix), pas par une refonte de la lib.

---

## 4. P2 — modèle de données et fusion

### Le problème

Le transport actuel applique le snapshot distant en écrasant tout le segment.
Si A fait `X=1` et B fait `Y=2` au même moment, l'un des deux états disparaît.
Pour des variables, il faut un merge **par clé**.

### Option 1 — LWW par clé avec versions de Lamport (recommandée)

Table d'entrées, une par variable :

```c
typedef struct {
    uint64_t version;        /* Lamport : max vu + 1 à chaque écriture locale */
    uint8_t  origin[16];     /* identité du nœud écrivain (tie-break déterministe) */
    uint8_t  flags;          /* deleted (tombe), exportée, ...                 */
    uint32_t name_len, value_len;
    /* name puis value, sans NUL interne */
} cdsm_var_entry_t;
```

- Chaque écriture locale : `version = max_seen + 1`, `origin = id du nœud`.
- À la réception : pour chaque clé, on garde l'entrée de plus grand couple
  `(version, origin)` (comparaison lexicographique) ; les autres sont
  ignorées. `max_seen` est mis à jour.
- Propriétés : fusion **commutative, associative et idempotente** — l'ordre
  d'arrivée des snapshots n'a pas d'importance. Deux écritures concurrentes
  sur **des clés différentes** sont toutes deux conservées ; sur la **même
  clé**, un gagnant déterministe (version, puis origine) est choisi.
- Tombstones : `unset X` écrit une entrée `deleted` avec une version
  supérieure ; un `set` ultérieur la remplace. Pas de garbage-collection
  nécessaire pour un shell (la table reste petite) ; sinon, purge après N
  jours hors ligne.
- Le payload du segment devient la **sérialisation de la table** (P3).

**Pourquoi Lamport + origine et pas un horodatage** : les horloges murales
divergent entre machines ; `(Lamport, origine)` donne un ordre total
déterministe sans synchronisation d'horloge. Coût : un entier 64 bits et 16
octets par entrée.

**Limite assumée** : deux `X=...` concurrents ⇒ un seul gagne (LWW), pas de
fusion de valeurs. C'est le comportement attendu d'une affectation.

### Option 2 — Journal d'opérations

Le payload est une suite d'opérations (`SET name value version origin`,
`DEL ...`) ; chaque nœud les applique dans l'ordre du flux TCP.

- **Avantages** : deltas petits, sémantique d'opérations explicite, extensions
  possibles (`APPEND`, `INCR`).
- **Inconvénients** : il faut un **log fiable et rejouable** (un nœud qui
  arrive ou qui rate des opérations doit recevoir un snapshot complet) ; le
  flux actuel est « état complet à chaque changement », pas un journal ; il
  faudrait un ack/retry ou un numéro de séquence par nœud. Complexité
  supérieure pour un gain marginal tant que la table est petite.
- **Verdict** : à garder comme évolution si la table devient grosse ou si l'on
  veut des opérations non idempotentes.

### Option 3 — Autorité centrale (le détenteur du jeton)

Toutes les écritures passent par le détenteur du jeton, qui séquence.

- **Avantages** : ordre global simple, merge trivial.
- **Inconvénients** : le jeton tourne toutes les ~100 ms ; chaque `set`
  devrait attendre le détenteur → latence et fragilité pendant les
  élections. Contraire à l'esprit du système.
- **Verdict** : non.

### Où exécuter le merge ?

Le segment est écrasé par `refresh_shm.c` sous le verrou SHM, avant toute
intervention de l'application. Trois emplacements possibles :

1. **Hook de merge dans la lib (recommandé).** Ajouter une API :
   ```c
   typedef int (*cdsm_merge_fn)(void *ctx, const unsigned char *remote,
                                size_t remote_len);
   void cdsm_set_merge_fn(cdsm_shm_info_t *inst, cdsm_merge_fn fn, void *ctx);
   ```
   Quand un callback est installé, `refresh_shm.c` l'appelle (sous le verrou
   SHM) **au lieu du `memcpy`** ; le callback fusionne l'état distant dans la
   table de l'agent et réécrit le segment. Retour 1 = l'état local a changé
   (le CRC est recalculé, `update_dsm` rediffusera). Le comportement par
   défaut (pas de callback) reste le `memcpy` actuel : **aucune régression**
   pour les applications existantes.
   - Effet de bord à trancher : la décision d'accepter sur `epoch > locale`
     doit être remplacée, en mode merge, par « toujours fusionner, adopter
     `max(epoch)` » ; les versions par clé rendent la régression impossible.
   - C'est la seule modification du cœur de la lib nécessaire à F-1
     (≈ 40 lignes + tests).

2. **Format de payload géré par la lib.** `cdsm_init_vars()` avec une table
   TLV interne et un merge intégré. Plus propre à terme, mais mélange
   transport et application ; change le contrat « blob opaque ».

3. **Merge côté agent après coup.** L'agent laisse la lib écraser, puis
   détecte et répare : course avec les autres threads, rediffusions inutiles.
   **À écarter.**

### Recommandation P2

**LWW par clé (version de Lamport + origine) et hook de merge** dans la lib.
C'est le plus petit changement qui donne la bonne sémantique, testable par
des propriétés (commutativité/idempotence) et sans toucher au format de trame
du transport (le payload reste un octet-stream de taille fixe).

---

## 5. P3 — taille fixe

Le segment est réservé au `cdsm_init` ; on ne peut pas l'agrandir sans
remapper tous les processus. Trois approches :

### Option 1 — **Sérialisation complète à chaque changement** (recommandée)

L'agent garde la table **en mémoire** (hors segment). À chaque écriture
locale ou après un merge, il sérialise **toute** la table dans `shm_ptr`
sous `cdsm_shm_lock`. Pas d'allocateur dans le segment, pas de
fragmentation, compaction implicite.

- Coût O(taille de la table) par écriture ; une table de quelques centaines de
  variables (≈ dizaines de Ko) se réécrit en µs, très en dessous du coût
  réseau.
- Budget : `CDSM_VARS_BUDGET` (défaut 1 Mio), **identique sur tous les nœuds**
  (les tailles différentes sont déjà rejetées et tracées par D-14). Au-delà :
  `shared_export` échoue proprement (`ENOSPC`), la variable locale n'est pas
  modifiée.
- Limites par entrée : nom ≤ 127 o, valeur ≤ 64 Kio (paramétrables), refus
  explicite.

### Option 2 — Allocateur dans le segment

Free-list, compaction périodique. Plus économe en réécritures, mais code
d'allocateur à tester (fragmentation, robustesse après `kill -9`), et le
merge doit lire/écrire dans le segment. **Sur-ingénierie** pour une table de
variables.

### Option 3 — Segment dynamique

`ftruncate` + remap + coordination de tous les lecteurs : POSIX ne permet pas
d'agrandir un mapping existant sans le refaire ; les shells devraient se
resynchroniser. **À écarter.**

### Recommandation P3

Sérialisation complète dans un budget fixe de 1 Mio par défaut, refus propre
au-delà, budget identique sur le cluster (documenté). Si le besoin grandit,
passer à un journal d'opérations (P2 option 2) plutôt qu'à un allocateur.

---

## 6. P4 — intégration bash

### Option A — **Builtin chargeable** (`enable -f`)

Un `.so` exposant `shared_export`, `shared_unset`, `shared_get`, `shared_list`,
`shared_sync`. Le builtin parle à l'agent en socket Unix ; il peut aussi
appeler `bind_variable()` pour que `$NAME` reflète immédiatement la valeur
locale.

- Avantages : pas de fork de bash, validation rapide de bout en bout (agent,
  table, merge, réseau), installation simple.
- Inconvénients : `enable -f` exige un `.so` compilé contre les en-têtes de la
  **version exacte** de bash (ABI des `struct builtin`) ; il faut empaqueter
  les en-têtes bash (paquet `bash-devel` ou copie vendorée) et suivre les
  versions. Sur Fedora, `enable -f` fonctionne (vérifié : le chargeur cherche
  bien `foo_struct`).
- Synchronisation des variables distantes : le builtin ne peut pas modifier
  les variables du shell de façon asynchrone. Passer par **`PROMPT_COMMAND`**
  (`shared_sync`) : les changements distants apparaissent entre deux
  commandes, pas pendant l'exécution d'une commande longue. C'est le
  compromis à documenter.
- UX : `shared_export FOO=bar` puis `$FOO` fonctionne localement ; pour voir
  les changements distants, `shared_sync` (automatisé via `PROMPT_COMMAND`).

### Option B — **Clone de bash patché** (`declare -c`)

Attribut « cluster » sur les variables, hook dans `bind_variable()` /
`unset`, et resynchronisation depuis le segment avant chaque invite (ou via
un thread + `PROMPT_COMMAND` interne).

- Avantages : UX transparente (`FOO=bar`, `$FOO`), c'est le cap F-1.
- Inconvénients : maintenance d'un fork de bash (GPLv3, suivi amont), gestion
  des sous-shells, des tableaux (v1 : scalaires seulement), de `unset` et des
  variables spéciales ; resynchronisation asynchrone délicate (un signal ne
  peut pas appeler `bind_variable` en toute sécurité — self-pipe + point de
  synchronisation dans la boucle d'exécution).
- C'est un chantier de plusieurs semaines, à faire **après** validation du
  backend par le builtin.

### Option C — Helper + fonction shell (`eval "$(cdsm-vars set ...)"`)

Aucune compilation contre bash : un binaire `cdsm-vars` parle à l'agent, et
une fonction shell fait `eval` du résultat. Très portable, mais lent
(un processus par opération) et l'UX reste explicite. Utile comme **repli**
sur les bash sans loadables, pas comme cible.

### Option D — Traps/`DEBUG`/LD_PRELOAD

Hacks fragiles, comportements dépendants de la version. **À écarter.**

### Recommandation P4

**Builtin chargeable d'abord** (valide tout le backend), **clone patché
ensuite** une fois la sémantique stabilisée. Prévoir dès maintenant que les
noms/attributs soient identiques entre les deux (`declare -c` ↔
`shared_export`), pour que la migration soit transparente.

---

## 7. Architecture recommandée

```
┌──────────┐  Unix SOCK_STREAM  ┌─────────────┐   libcdsm    ┌──────────┐
│ bash A   │◄──────────────────►│             │◄────────────►│ réseau   │
│ builtin  │                    │ cdsm-agent  │  SHM + TCP   │ cluster  │
└──────────┘                    │ (1/machine) │              └──────────┘
┌──────────┐                    │  table en   │
│ bash B   │◄──────────────────►│  mémoire    │
└──────────┘                    └─────────────┘
                                      │
                               segment SHM (payload TLV,
                               1 Mio, hook de merge)
```

- **Agent** : `cdsm-agent` **système**, un par (machine, cluster), config
  protégée (token/CIDR/port non exposés aux shells) ; socket
  `/run/cbash/<cluster>.sock`, répertoire 0750 `root:cdsm`, socket 0660
  `root:cdsm` ; `SO_PEERCRED` + `SO_PEERGROUPS` vérifient l'appartenance au
  groupe autorisé (v1 : `cdsm`) ; `PR_SET_DUMPABLE=0` ; journalisation via
  `Log`. Démarrage par `systemd` **socket activation** : le premier client
  réveille l'agent, qui tourne sous un compte de service (pas sous l'uid du
  shell).
- **RPC** : trames `[u32 type][u32 len][payload]` ; `SET`, `DEL`, `GET`,
  `LIST`, `SUBSCRIBE`, `NOTIFY`, `PING`. Une seule écriture à la fois
  (mutex) ; sérialisation du segment sous `cdsm_shm_lock` ; notification des
  abonnés après changement.
- **Builtin** : ouvre la socket, `SET`/`DEL` à l'affectation, `bind_variable`
  locale, `shared_sync` sur `PROMPT_COMMAND` pour appliquer les `NOTIFY`.
- **Payload** : en-tête (magic, version, count, max_seen) + entrées TLV.
  Budget vérifié à la sérialisation.

### Cycle d'une écriture

1. `shared_export FOO=bar` → RPC `SET` à l'agent.
2. L'agent met à jour sa table en mémoire (`version = max_seen+1`,
   `origin = id`), sérialise sous `cdsm_shm_lock`.
3. `update_dsm` détecte le CRC, attend le jeton, diffuse l'état complet.
4. Les agents distants reçoivent, le hook de merge fusionne par clé, le CRC
   local change si l'état a progressé ; le nœud rediffuse au tour suivant si
   nécessaire (convergence).
5. Chaque agent notifie ses shells ; `shared_sync` met à jour `FOO`.

### Cycle d'une lecture distante

Aucun aller-retour réseau : la table est déjà dans la mémoire de l'agent
local. `shared_get` lit la mémoire (ou la copie locale). Le shell n'a pas
besoin d'attendre un scan.

---

## 8. Plan de mise en œuvre proposé

| Étape | Contenu | Oracle |
|---|---|---|
| **M0. Prototype mono-machine** | bibliothèque de table TLV (sérialisation, merge LWW, budget) + agent + RPC + builtin minimal `shared_export`/`shared_sync` | tests unitaires de fusion (ordre d'application aléatoire ⇒ même table) ; script bash à deux shells |
| **M1. Multi-machine** | agent sur deux machines/nœuds, merge hook dans la lib, convergence | scénario loopback/netns : `FOO` écrit sur A vu sur B ; deux clés concurrentes conservées ; même clé ⇒ gagnant déterministe |
| **M2. Robustesse** | agent qui redémarre, budget, tombstones, valeurs binaires, erreurs, abonnements | rejeu, agent tué, saturation du budget, redémarrage de nœud |
| **M3. Builtin complet** | `unset`, `list`, complétion, `PROMPT_COMMAND`, statut | tests bash (bats ou scripts) |
| **M4. Clone patché** | `declare -c`, hook `bind_variable`, resynchronisation avant invite | mêmes scénarios, UX transparente |

Chaque étape est livrable et testable ; M0–M2 ne touchent au cœur de la lib
que par le hook de merge.

---

## 9. Risques et points à trancher

1. **Portée des variables** : uniquement les variables explicitement
   marquées (`shared_export` / `declare -c`) — jamais `BASH*`, `IFS`, `PS1`,
   les fonctions. Un `set` sans marquage reste local.
2. **`shared_export` exporte-t-il localement ?** Proposition : oui (la
   variable devient une variable shell normale, en plus d'être partagée), pour
   que `$FOO` et les sous-processus la voient. À valider.
3. **Conflit même clé** : LWW déterministe (version, origine). Faut-il
   avertir l'utilisateur quand une écriture locale perd ? Proposition :
   `shared_status`/log, pas d'erreur bloquante.
4. **Sécurité locale** : agent **partagé** par machine/cluster ; accès par
   socket 0660 dans `/run/cbash`, groupe autorisé `cdsm` ;
   `SO_PEERCRED` + `SO_PEERGROUPS`. Tous les membres autorisés lisent/écrivent
   toutes les variables en v1 (documenté) ; l'isolation par uid ou des ACL par
   variable sont des évolutions ultérieures.
5. **Persistance** : l'état vit dans la mémoire de l'agent et le segment ; il
   disparaît si tous les agents s'arrêtent. Persistance disque optionnelle
   (hors v1).
6. **ABI bash** : le builtin doit être recompilé par version de bash
   (en-têtes vendorés ou `bash-devel`). Prévoir un test d'installation qui
   charge le `.so` avec `enable -f`.
7. **Budget identique sur le cluster** : comme `shm_size` (D-14), un budget
   différent fait rejeter les snapshots — message explicite à ajouter.
8. **Taille/valeur** : noms `[A-Za-z_][A-Za-z0-9_]*` (v1), valeurs
   arbitraires sans NUL, limite par entrée.
9. **Sous-shells et `export`** : un sous-shell qui écrit une variable partagée
   doit-il propager ? Proposition v1 : oui, l'attribut est hérité ; les
   tableaux et les namerefs sont refusés explicitement.
10. **Agent unique par cluster et par machine** : service système, socket
    `/run/cbash/<cluster>.sock` (nom de cluster fourni par la config, pas le
    token) ; plusieurs clusters ⇒ plusieurs instances. L'accès est contrôlé
    par le groupe autorisé, pas par l'uid du shell.

---

## 10. Résumé comparatif

| Décision | Option retenue | Pourquoi |
|---|---|---|
| Multi-processus | **Agent par machine** | Aucune refonte de l'état réseau ; cycle de vie des shells |
| Merge | **LWW par clé (Lamport, origine)** | Comprend les écritures concurrentes, déterministe, idempotent |
| Emplacement du merge | **Hook dans la lib** | Seul changement du cœur, comportement par défaut inchangé |
| Taille | **Sérialisation complète, budget 1 Mio** | Pas d'allocateur, compaction gratuite, refus propre |
| Intégration bash | **Builtin chargeable, puis clone patché** | Valide le backend vite, garde l'UX transparente pour la fin |
| Démarrage agent | **Socket activation systemd** | Agent système partagé : le premier client le réveille ; un shell utilisateur ne peut pas lancer un agent sous un autre uid |

Estimation indicative : M0–M2 **1 à 2 semaines**, M3 **2 à 3 jours**,
M4 (clone bash) **2 à 4 semaines** selon le niveau de transparence visé.

---

## 11. Décisions d'arbitrage (2026-12-14)

Arbitrage rendu avec Cloud4t0r. Les options marquées « recommandées » dans le
document sont retenues, sauf le démarrage de l'agent (auto-spawn choisi).

| Sujet | Décision |
|---|---|
| **P1 — multi-shell** | **Agent par machine** (`cdsm-agent`, un par couple machine/cluster), shells via socket Unix. Pas d'API d'attach ni d'élection de propriétaire. |
| **P2 — merge** | **LWW par clé** `(version Lamport, origine 16 o)` + **hook de merge dans la lib** ; le `memcpy` reste le comportement par défaut sans hook. |
| **P3 — taille** | **Sérialisation complète** de la table dans le segment, budget **1 Mio** par défaut, identique sur le cluster, refus `ENOSPC` propre. |
| **P4 — bash** | **Builtin chargeable d'abord** (`enable -f`), clone patché (`declare -c`) ensuite. |
| **§9.1 — portée** | Opt-in strict via `shared_export` ; refus explicite des variables spéciales bash. |
| **§9.2 — export local** | `shared_export FOO=bar` crée une variable shell locale **avec attribut exporté** (visible par `$FOO` et dans l'environnement des commandes externes), en plus de l'entrée partagée. |
| **§9.3 — conflit même clé** | LWW `(version, origine)` ; **log + compteur `shared_status`**, pas d'erreur bloquante. |
| **§9.4 — sécurité locale** | **Agent partagé multi-utilisateur** : socket 0660 `/run/cbash`, groupe autorisé `cdsm`, `SO_PEERCRED` + `SO_PEERGROUPS`, `PR_SET_DUMPABLE=0`. Tous les membres autorisés partagent les variables en v1 ; isolation par uid/ACL plus tard. |
| **§9.5 — persistance** | **Volatile en v1** : mémoire agent + segment ; perdu si tous les agents s'arrêtent. Persistance disque hors v1. |
| **§9.6 — en-têtes bash** | Compilation contre **`bash-devel` système** (en-têtes de la version installée), contrôle de version au build, test `enable -f` à l'installation. |
| **§9.7 — budget** | Budget dans l'en-tête du payload ; un budget différent est rejeté avec message explicite (logique D-14). |
| **§9.8 — noms/valeurs** | Noms `[A-Za-z_][A-Za-z0-9_]*`, casse significative ; valeurs octets sans NUL ; défauts nom ≤ 127 o / valeur ≤ 64 Kio, configurables. |
| **§9.9 — sous-shells** | Le sous-shell **hérite de l'attribut et propage** ses écritures ; tableaux, namerefs et variables spéciales refusés. |
| **§9.10 — agents** | Un agent système par (machine, cluster) ; socket `/run/cbash/<cluster>.sock` (nom de cluster, pas le token), accès par groupe autorisé. |
| **Multi-uid** | **Oui** : plusieurs uid sur la même machine partagent le cluster via l'agent système et le groupe `cdsm`. Le modèle « même uid » est abandonné. |
| **Démarrage agent** | **Socket activation systemd** : le premier client réveille l'agent. Le builtin ne peut pas lancer un agent système sous un autre uid ; en mode développement, un agent explicite avec `--socket` reste possible. |

**Point à trancher en M2** (identifié pendant l'arbitrage) : au redémarrage de
l'agent, `max_seen` repart de 0. Une écriture locale immédiate pourrait perdre
au merge face aux versions déjà présentes. Options : attendre la première
synchro avant d'accepter un `SET`, ou initialiser le compteur d'une manière
compatible avec les pairs. À documenter/tester avant M2.
Le risque principal n'est ni le réseau ni la crypto (déjà en place) : c'est
la **sémantique bash** (portée, sous-shells, synchronisation) et la
maintenance du fork.
