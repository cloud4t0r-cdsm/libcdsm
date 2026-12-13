# Harnais d'intégration réseau — libcdsm

Deux nœuds libcdsm sur deux IP distinctes, pour prouver le chemin réseau
complet : découverte → handshake → jeton → chiffrement → convergence de la
SHM, y compris après un redémarrage brutal et pendant une écriture intensive.

Deux modes :

- **netns** (défaut si les user namespaces sont disponibles) : deux *network
  namespaces* reliés par veth, chacun avec un `/dev/shm` privé ;
- **loopback** (repli sans privilège, utilisé en CI Docker) : les deux nœuds
  tournent sur l'hôte, épinglés sur `127.99.0.1` / `127.99.0.2` (la route
  loopback couvre tout `127/8`, donc ces adresses sont liables sans
  `CAP_NET_ADMIN`). Les segments SHM sont suffixés par run
  (`CDSM_LAB_SHM_TAG`) pour ne pas collisionner dans le `/dev/shm` partagé, et
  chaque nœud lie ses sockets sortants à son IP (`CDSM_LAB_LOCAL_IP`) pour que
  les pairs restent distinguables par IP source.

## Pourquoi des netns

La SHM POSIX (`shm_open`) est **globale à la machine**. Deux processus lancés
sur la même machine avec le même token partageraient le même segment, et la
convergence serait observée par la mémoire locale — le test ne prouverait rien
sur le réseau. D'où deux netns, chacun avec un `/dev/shm` **privé** (mount
namespace + tmpfs), ce qui rend la co-location honnête.

Second bénéfice : chaque netns ne contient que `lo` + sa veth, donc
`find_local_ip_in_network_cidr()` est déterministe et le défaut **D-1**
(alias loopback pris pour des pairs) ne peut pas polluer les mesures.

## Prérequis

- **Mode netns** : Linux, user namespaces activées — pas besoin d'être root ;
  `unshare`, `nsenter`, `ip`, `gcc`.
- **Mode loopback** : gcc seulement (aucun privilège, aucun outil réseau).
- la bibliothèque compilée (`../../build/src/.libs`)

Le mode est choisi automatiquement (`CDSM_LAB_MODE=auto`) : netns si
`unshare -Ur` fonctionne, sinon loopback. Forçable avec
`CDSM_LAB_MODE=netns|loopback`. En mode netns, le script se ré-exécute dans
`unshare -Ur`. Les veth sont créés *depuis* netns A : on ne peut pas créer de
device dans un netns hérité (`RTNETLINK: Operation not permitted`), mais on
peut y entrer puis opérer.

## Usage

```sh
cd libcdsm/tests/netns
./run_tests.sh              # tous les scénarios (~8 min)
./run_tests.sh S1 S6        # sélection
CDSM_LAB_KEEP=1 ./run_tests.sh    # conserve le workdir pour inspection
```

Variables : `CDSM_LAB_MODE` (`auto`), `CDSM_LAB_PORT` (9700),
`CDSM_LAB_TOKEN` (CDSMTOKEN42), `CDSM_LAB_DIR`, `CDSM_LAB_LIBDIR`,
`CDSM_LAB_BIN`, `CDSM_INIT_TIMEOUT_MS`. Knobs de la bibliothèque, posés
uniquement par le harnais : `CDSM_LAB_LOCAL_IP` (IP locale épinglée, validée
contre le CIDR) et `CDSM_LAB_SHM_TAG` (suffixe des noms de segment).

Boucle ASan+UBSan (compile le lab instrumenté, rejoue S1+S3, garde les
rapports) :

```sh
./run_asan_loop.sh 20 /tmp/asan-loop
```

`CDSM_LAB_LIBDIR` permet de pointer la suite vers une **autre** compilation de
la bibliothèque — c'est ainsi qu'on démontre qu'un test détecte vraiment le
défaut qu'il cible (voir « Contre-preuves »).

## Topologie

```
mode netns                          mode loopback
netns A            netns B          processus A            processus B
10.99.0.1  <veth>  10.99.0.2        127.99.0.1   (lo)     127.99.0.2
/dev/shm privé A   /dev/shm privé B /dev/shm partagé, segments suffixés
CIDR 10.99.0.0/30                   CIDR 127.99.0.0/30
ports 9700 / 9701 / 9702 (identiques, sur des IP distinctes)
```

Le `/30` borne le scan à 4 adresses : rapide et déterministe. S7 utilise un
CIDR séparé (10.98.0.0/24 ou 127.98.0.0/24) et un port décalé.

## L'agent (`cdsm_lab.c`)

Pilotable par stdin, il **observe en continu** (200 ms) et émet une ligne à
chaque changement de `seq`/`word`/`pattern`/`epoch`/`shm_initialized` — c'est ce
qui permet de constater une convergence *ou son absence* sans polling externe.

```
wpad                     remplit `pad` en pseudo-aléatoire
w <word_hex> <who>       écriture instantanée
burst <n> <delay_ms> <us> <who>
                         n écritures ; <us> = temporisation entre les octets du
                         motif (0 = instantané) ; <delay_ms> = pause entre
                         deux écritures
r                        rapport immédiat
t                        compteurs d'observabilité (sent/recv/rej/dec/echo)
s <ms>                   dort <ms> en continuant d'observer
q                        arrêt propre
```

Sortie :

```
LAB <label> <event> seq=.. word=0x.. who=.. pat=.. coherent=<0|1> torn=<n> epoch=.. init=..
LAB <label> stats sent=.. recv=.. rej=.. dec=.. echo=..
```

`epoch` et `shm_initialized` sont lus sous `h->lock` : ce sont des champs
internes de la lib, exposés par `cdsm_shm.h`.

### Structure du payload : pourquoi `pad` et `pattern`

```c
typedef struct {
    unsigned long long seq;
    unsigned int       word;
    char               who[32];
    unsigned char      pad[1 MiB];    /* pseudo-aléatoire */
    unsigned char      pattern[8];    /* 8 octets égaux à `word` */
} lab_shm_t;
```

`pattern` est un **détecteur de lecture déchirée** (cible D-3). L'ancien
`broadcast_shm_to_cluster` compressait `shm_ptr` sans `sem_wait` :
l'application écrivait pendant que zlib lisait, et le pair recevait une image
mi-ancienne mi-nouvelle.

Trois choix rendent le défaut observable — chacun a coûté une itération :

1. **`pad` de 1 Mio pseudo-aléatoire** : zlib doit parcourir tout le segment
   (~15 ms), donc la lecture s'étale dans le temps au lieu d'être instantanée.
2. **`pattern` en FIN de structure** : zlib compresse séquentiellement, il lit
   les premiers octets en quelques µs. Le motif doit être atteint *au moment*
   où l'application écrit, donc après les ~15 ms de compression du remplissage.
3. **Écriture quasi continue** (`burst 2000 5 300`) : les 8 octets du motif sont
   écrits un par un avec 300 µs d'écart, en tenant le sémaphore. Fenêtre
   d'observation : ~2,4 ms toutes les ~7 ms.

Calibration : `tests/unit/torn_bench.c` (`make torn-bench`) mesure **~86 %**
de lectures non verrouillées qui voient un motif mélangé dans ces conditions.

## Scénarios

| # | Vérifie |
|---|--------|
| **S1** | Convergence de base : B écrit, A reçoit la valeur. Prouve le chemin réseau. |
| **S2** | Pureté de topologie : aucune IP hors CIDR dans les logs (contrôle D-1). |
| **S3** | `kill -9` + **relance immédiate** (< intervalle de scan ~10 s). Vérifie la détection par iid. |
| **S4** | **Contrôle** : `kill -9` + attente de 2 scans (> 20 s) avant relance. |
| **S6** | **Lecture déchirée** (D-3) : A martèle la SHM, B vérifie que le motif reçu est toujours homogène. Vérifie aussi `echo > 0` (R-10 : B ne re-diffuse pas les états reçus). |
| **S7** | Alias locaux (D-1) : un nœud, deux adresses dans le CIDR ; il ne doit s'enregistrer qu'une fois et n'écouter que sur l'IP canonique. |
| **S8** | Tailles SHM différentes (D-14) : B relancé avec un segment plus grand ; A doit tracer le rejet et ne rien appliquer. |
| **S9** | Client muet sur le listener de données (R-2) : il se connecte et n'envoie rien ; A doit quand même recevoir un snapshot de B après le timeout. |
| **S10** | Mort du détenteur du jeton (R-3) : A est figé (SIGSTOP) alors que B attend le jeton ; après purge de A au scan, B doit se réattribuer le jeton. A est relancé (SIGCONT) avant S5. |
| **S5** | Arrêt propre. **Doit rester le dernier** : il arrête les deux nœuds, sinon les scénarios suivants tourneraient avec des processus morts et leurs assertions seraient *vacuously* vraies. |

## Résultats (2026-12-13, v7)

```
mode netns    : PASS 25 / FAIL 0
mode loopback : PASS 25 / FAIL 0
```

Sous **ASan + UBSan** (binaire instrumenté, mêmes scénarios) : 13 PASS, **aucune
trace** sanitizer dans les logs des deux nœuds.

### Contre-preuves

Un test qui ne peut pas échapper ne teste rien. Chaque scénario a donc été
rejoué contre une bibliothèque compilée **avec le défaut réintroduit** :

| Cible | Bibliothèque actuelle | Avec le défaut réintroduit |
|---|---|---|
| **S3** (détection iid) | PASS | **FAIL** — B bloqué 30 s dans `cdsm_init`, `epoch=1` pendant que le pair est à `epoch=5` |
| **S6** (lecture déchirée) | 0 déchirure / 159 réceptions | **52 déchirures / ~110 réceptions** — `pat=36363636363535` (7 octets à `0x36`, un à `0x35`) |
| **S9** (client muet, R-2) | 2 PASS (A reçoit B malgré le client muet) | **1 FAIL** — A reste bloqué > 12 s, aucun snapshot |
| **S10** (mort du détenteur, R-3) | 3 PASS (B reprend le jeton) | **2 FAIL** — B reste bloqué, `token=0` |
| **S6** (`echo`, R-10) | `echo > 0` | **1 FAIL** — `echo=0`, les états reçus sont re-diffusés |
| **Boucle ASan S1+S3** (R-14) | 33 runs propres | `d8c4fef` : **heap-use-after-free** run 14/15 (`min_ip` après `WRUNLOCK`) |
| **test_protocol** (SIGPIPE) | 11 PASS | **FAIL** — « SIGPIPE a ete delivre au handler » |

Méthode : recompiler la lib avec le correctif annulé dans un répertoire
séparé, puis pointer `CDSM_LAB_LIBDIR` dessus.

```
CDSM_LAB_LIBDIR=/chemin/vers/lib-avant ./run_tests.sh
```

S3 vérifie le **mécanisme** (l'iid a bien changé et A a ré-enfilé B), pas
seulement le résultat — sinon il passerait aussi bien avec le seul timeout.

## Limites connues

- **D-6 n'est pas exerçable** : en mode netns, `/dev/shm` est privé par nœud ;
  en mode loopback, les noms sont suffixés par run. Dans les deux cas, un nœud
  ne peut pas démonter le segment d'un pair local. Ce qui est vérifié en
  revanche : les noms sont dérivés du secret et du port
  (`cdsm_shm_<empreinte>_<port>`).
- **Collision d'epoch** (nœud relancé qui écrit avant tout push alors que le
  pair est à `epoch=2`) non couverte : difficile à garantir l'alignement exact
  sans instrumentation. C'est le risque résiduel le plus sérieux — divergence
  **définitive**, sans blocage ni log d'erreur.
- Durées calibrées pour un intervalle de scan de 10 s (codé en dur,
  `scanlan.c`). Si le scan devient configurable, ajuster S3/S4.
- Aucune mesure de performance.
