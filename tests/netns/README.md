# Harnais d'intégration netns — libcdsm

Deux nœuds libcdsm dans deux *network namespaces* distincts, pour prouver le
chemin réseau complet : découverte → handshake → jeton → chiffrement →
convergence de la SHM, y compris après un redémarrage brutal.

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

- Linux, user namespaces activées — **pas besoin d'être root**
- `unshare`, `nsenter`, `ip`, `gcc`
- la bibliothèque compilée (`../../build/src/.libs`)

Le script se ré-exécute automatiquement dans `unshare -Ur`. Les veth sont
créés *depuis* netns A : on ne peut pas créer de device dans un netns hérité
(`RTNETLINK: Operation not permitted`), mais on peut y entrer puis opérer.

## Usage

```sh
cd libcdsm/tests/netns
./run_tests.sh              # tous les scénarios
./run_tests.sh S1 S3        # sélection
CDSM_LAB_KEEP=1 ./run_tests.sh    # conserve le workdir pour inspection
```

Variables : `CDSM_LAB_PORT` (9700), `CDSM_LAB_TOKEN` (CDSMTOKEN42),
`CDSM_LAB_DIR`, `CDSM_LAB_LIBDIR`, `CDSM_LAB_BIN`, `CDSM_INIT_TIMEOUT_MS`.

## Topologie

```
netns A                          netns B
va 10.99.0.1/30  <-- veth -->  10.99.0.2/30 vb
/dev/shm privé A                /dev/shm privé B
CIDR 10.99.0.0/30, ports 9700 / 9701 / 9702
```

Le `/30` borné le scan à 4 adresses : rapide et déterministe.

## L'agent (`cdsm_lab.c`)

Pilotable par stdin, il **observe en continu** (200 ms) et émet une ligne à
chaque changement de `seq`/`word`/`epoch`/`shm_initialized` — c'est ce qui
permet de constater une convergence *ou son absence* sans polling externe.

```
w 1111 alice   écrit (seq++, word=0x1111, who=alice)
r              rapport immédiat
s 3000         dort en continuant d'observer
q              arrêt propre
```

Sortie : `LAB <label> <event> seq=.. word=0x.. who=.. epoch=.. init=..`

`epoch` et `shm_initialized` sont lus sous `h->lock` : ce sont des champs
internes de la lib, exposés par `cdsm_shm.h`.

## Scénarios

| # | Vérifie |
|---|--------|
| **S1** | Convergence de base : B écrit, A reçoit la valeur. Prouve le chemin réseau. |
| **S2** | Pureté de topologie : aucune IP hors CIDR dans les logs (contrôle D-1). |
| **S3** | `kill -9` + **relance immédiate** (< intervalle de scan ~10 s). Vérifie la détection par iid. |
| **S4** | **Contrôle** : `kill -9` + attente de 2 scans (> 20 s) avant relance. |
| **S5** | Arrêt propre des deux nœuds. |

## Résultat (2026-10-02, libcdsm 1.0.0 + correctif iid)

```
PASS : 11
FAIL : 0
```

### Avant le correctif

S3 échouait : `FAIL — B n'a jamais rendu la main depuis cdsm_init -> BLOQUE 30 s`.
Le nœud relancé restait bloqué indéfiniment, `epoch=1`, pendant que son pair
était à `epoch=5`, et aucun log ne mentionnait plus le pair disparu.

### Après le correctif

S3 passe et **vérifie le mécanisme**, pas seulement le résultat :

```
PASS  B a rendu la main (cdsm_init termine)
PASS  A a detecte le redemarrage de B par changement d'iid
      (re-enfilement meme sans scan intermediaire)
PASS  B a bien recu l'etat de A (word=0x0000AAAA)
```

Côté pair A :

```
[scanlan.c] Pair à initialiser : 10.99.0.2
[jeton.c][init-queue] Ajout 10.99.0.2 (total=1)
```

Côté pair relancé B : `Scan initial effectué (2 hôtes détectés)` puis
`Initialisation SHM confirmée (epoch=5)` **2 s après** son lancement — sans
avoir eu besoin qu'un scan intermédiaire remarque son absence.

S4 reste le contrôle : le chemin « le scan voit le pair disparaître » continue
de fonctionner, il n'est plus le seul mécanisme.

### Validé aussi sous sanitizer

Suite complète passée sous **AddressSanitizer + UndefinedBehaviorSanitizer**
(bin instrumenté, mêmes scénarios) : 11 PASS, 0 FAIL, **aucune trace**
sanitizer dans les logs des deux nœuds.

## Limites connues

- **D-6 n'est pas exerçable ici** : le `/dev/shm` est privé par nœud, donc un
  nœud ne peut pas démonter le segment d'un pair local. Ce qui est vérifié en
  revanche : les noms portent désormais le port (`cdsm_shm_<token>_<port>`), et
  deux clusters de même token mais ports différents ne se recouvrent plus
  (éprouvé hors harnais).
- Le scénario « collision d'epoch » (nœud relancé qui écrit avant tout push
  alors que le pair est à `epoch=2`) n'est pas couvert : difficile à garantir
  l'alignement exact sans instrumentation supplémentaire. C'est le risque
  résiduel le plus sérieux — il donne une divergence **définitive**, sans
  blocage ni log d'erreur.
- Durées calibrées pour un intervalle de scan de 10 s (codé en dur,
  `scanlan.c`). Si le scan devient configurable, ajuster S3/S4.
- Aucune mesure de performance (le CRC32 toutes les 100 ms n'est pas mesuré).