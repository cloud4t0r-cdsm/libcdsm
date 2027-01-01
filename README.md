# libcdsm

Bibliothèque C pour la synchronisation et le partage de mémoire distribuée sur un cluster local.

## Description

libcdsm permet de synchroniser des données entre plusieurs nœuds d’un cluster via la mémoire partagée POSIX, un mutex robust placé dans le segment, des threads et des communications réseau TCP. Elle intègre la découverte automatique des membres du cluster, la gestion d’un jeton de coordination, la compression/chiffrement des données échangées, et un système de logs avancé.

## Table des matières

1. [Description](#description)
2. [Fonctionnalités principales](#fonctionnalites-principales)
3. [Installation](#installation)
4. [Quick start](#quick-start)
5. [Utilisation](#utilisation)
6. [Architecture](#architecture)
7. [Gestion dynamique des nœuds](#gestion-dynamique-des-nœuds)
8. [Programmes de test](#programmes-de-test)
9. [Configuration](#configuration)
10. [Flux d'initialisation des nouveaux nœuds](#flux-dinitialisation-des-nouveaux-noeuds)
11. [Versionnement et Epoch](#versionnement-et-epoch)
12. [Réinitialisation proactive de la SHM](#reinitialisation-proactive-de-la-shm)
13. [Gestion du jeton](#gestion-du-jeton)
14. [Handshake de découverte](#handshake-de-decouverte-et-filtrage-token)
15. [Architecture du scan reseau](#architecture-du-scan-reseau)
16. [Schéma d’élection IP](#schema-election-ip)
17. [Format header binaire](#format-header-binaire)
18. [Schéma du cycle du jeton](#schema-cycle-du-jeton)
19. [Bonnes pratiques d'integration](#bonnes-pratiques-dintegration)
20. [Exemple simplifie de cycle](#exemple-simplifie-de-cycle)
21. [FAQ](#faq-extraits)
22. [Schéma global](#schema-global)
23. [Schéma protocole réseau](#schema-protocole-reseau)
24. [Glossaire](#glossaire)
25. [Troubleshooting](#troubleshooting)
26. [Changelog](#changelog-synthetique-recent)
27. [Modele de securite](#modele-de-securite)
28. [API Reference](#api-reference)
29. [Versionnement de la bibliotheque](#versionnement-de-la-bibliotheque)
30. [Projet bash a variables cluster (F-1)](#projet-bash-a-variables-cluster-f-1)
31. [Roadmap](#roadmap)
32. [Sécurité](#securite)
33. [Contribuer](#contribuer)
34. [Auteur](#auteur)
35. [Licence](#licence)
36. [Statut](#statut)

## Fonctionnalites principales

- Découverte automatique des nœuds du cluster (scan réseau CIDR)
- Synchronisation de la mémoire partagée entre nœuds
- Compression (zlib) et chiffrement (AES-256-GCM, OpenSSL) des données
- Système de jeton signé (HMAC-SHA256) pour la coordination des accès
- Logs multi-niveaux (info, warning, error, stdout, stderr)

## Installation

**Installation RPM et sources détaillée : [`INSTALL.md`](INSTALL.md).**

### Paquet RPM portable

Le pipeline produit `libcdsm-1.0.2-1.x86_64.rpm` signé GPG (artifact
`expire_in: never`, et Generic Packages sur tag), construit en base
**Debian 11 / glibc 2.31** avec OpenSSL et zlib **statiques** : glibc ≥ 2.31
requise (Debian 11+, Ubuntu 22.04+, RHEL/Rocky 9+, Fedora récent). Pour une
glibc antérieure ou une autre libc, installer depuis les sources.

```sh
sudo dnf install ./libcdsm-1.0.2-1.x86_64.rpm
sudo ldconfig
pkg-config --modversion libcdsm
```

### Prerequis

- Linux (POSIX)
- Bibliothèques : OpenSSL ≥ 3.2 (Argon2id), zlib, pthread
- Outils : autotools, gcc

### Compilation depuis les sources

```sh
./autoregenere.sh
cd build
make
sudo make install     # installe lib, en-têtes /usr/local/include/cdsm, .pc
sudo ldconfig
```

## Quick start

Lancer deux nœuds de test sur un /24 local (ex : `192.168.1.0/24`).

**À savoir avant de commencer** :

- Les exécutables de démonstration **ne prennent pas de token en paramètre** :
  `sample` en a un en dur (`"AEXYZ345678B"`), `cdsm_view` et `cdsm_node` prennent
  `CDSM_TEST_TOKEN` défini dans `src/cdsm_test_shared.h`. Aucune variable
  d'environnement n'est lue. Pour tester avec ton propre token, écris ton propre
  `cdsm_init(token, cidr, port, taille)`.
- **Deux nœuds du même cluster ne peuvent pas tourner sur la même machine** :
  `cdsm_init` vérifie au pré-vol que `port`, `port+1` et `port+2` sont libres et
  retourne `NULL` sinon. Lancer `sample` deux fois de suite sur le même port échoue
  donc volontairement au second lancement.
- Pour voir deux nœuds se synchroniser **sur une seule machine**, utilise le
  harnais d'intégration réseau (`tests/netns`) :

```sh
cd build/tests/netns && ./run_tests.sh      # 10 scénarios, 25 assertions
CDSM_LAB_MODE=loopback ./run_tests.sh       # sans privilege (CI Docker)
```

  Le mode `netns` (namespaces réseau + veth) est choisi s'il est disponible ;
  sinon le mode `loopback` épingle les nœuds sur `127.99.0.x` — aucun
  privilège, fonctionne dans un conteneur standard. Détails :
  `tests/netns/README.md`.

Fuzzing du parseur de trame (transport, header crypto/GCM, aller-retour) :
voir `tests/fuzz/README.md` (build libFuzzer + mode fichier). Boucle
ASan+UBSan S1+S3 : `tests/netns/run_asan_loop.sh`.

Sanitizers et installation, rejouables à la main et dans la CI (stage `test`) :
`ci/asan.sh` (ASan/UBSan sur la suite unitaire, **20 PASS attendu**),
`ci/tsan.sh` (TSan via clang — échoue explicitement si le runtime ne se lie pas,
**20 PASS sans rapport attendu**) et `ci/install_check.sh` (`make install` dans
un staging temporaire + `pkg-config`, compilations **et exécutions** des deux
formes d'inclusion `<libcdsm.h>` / `<cdsm/libcdsm.h>`).
Couverture : `ci/coverage.sh` (build `--coverage`, `make check`, harnais
loopback puis résumé `gcov` par fichier ; total mesuré **81,3 %**, job
`coverage-job` sur schedule de qualité avec `CI_QUALITY=1`, aux côtés de
`fuzz-job` ; le schedule fréquent issues/PR ne les exécute pas).

Sur deux machines réelles, même token / même réseau / même port :

```sh
# machine A et machine B
./build/src/sample 192.168.1.0/24 9000
```

Vérifier dans les logs (`libcdsmlog_<hash>.log`, `libcdsmlog_<hash>.err` dans le
répertoire courant) que le second nœud reçoit un snapshot et que le handshake
n'a retenu aucune IP étrangère. Les fichiers tournent à 10 Mio vers `<nom>.1`
et leur nom dérive du secret, jamais du token.

Écrire dans la SHM : `sample` attend un `Entrée` au clavier puis incrémente son
compteur — voir `src/sample.c` pour le mécanisme d'écriture.

Arrêt : `sample` appelle `cdsm_cleanup` quand il sort normalement (après 10
incrémentations). **`kill` (SIGTERM) ne déclenche pas le nettoyage** — aucun
gestionnaire de signal n'est installé dans les démos : le nom du segment reste
dans `/dev/shm`. Le prochain `cdsm_init` sur le même couple (token, port) le
remettra à zéro, ce qui est le comportement voulu, mais un `kill -9` pendant une
prise de verrou laisse le mutex robust en `EOWNERDEAD` (géré et journalisé).

## Utilisation

Exemple d’utilisation :

```sh
./sample <cidr> <port>
```

Dans votre code :

```c
#include <libcdsm.h>

cdsm_shm_info_t *shm_info = cdsm_init(token, cidr, port, sizeof(my_struct));
if (!shm_info) return EXIT_FAILURE;   // token/CIDR invalides, IP absente du CIDR, ports pris

my_struct *data = (my_struct *) shm_info->shm_ptr;

/* Toute lecture/écriture concurrente avec les threads de la bibliothèque passe
   par le verrou. `shm_sem` est déprécié et vaut NULL : un `if (shm_info->shm_sem)
   sem_wait(...)` ne verrouillerait rien du tout. */
if (cdsm_shm_lock(shm_info) == 0) {
    data->count++;
    cdsm_shm_unlock(shm_info);
}

cdsm_cleanup(shm_info);   // uniquement au arrêt du processus
```

Compilation après `make install` (les en-têtes sont posés dans
`$(includedir)/cdsm/`) :

```sh
gcc $(pkg-config --cflags --libs libcdsm) mon_programme.c -o mon_programme
```

`pkg-config --cflags libcdsm` rend les deux chemins, `-I$(includedir)` **et**
`-I$(includedir)/cdsm`. Le second est indispensable : `libcdsm.h` inclut ses
voisins en `<cdsm_shm.h>` (chevrons), donc sans lui ni `#include <libcdsm.h>` ni
`#include <cdsm/libcdsm.h>` ne se résolvent. À la main, équivalent :

```sh
gcc -I/usr/local/include -I/usr/local/include/cdsm mon_programme.c -o mon_programme \
    -L/usr/local/lib -lcdsm -lssl -lcrypto -lz -lpthread
```

Les deux formes d'inclusion fonctionnent : `#include <libcdsm.h>` (avec le second
`-I`) comme `#include <cdsm/libcdsm.h>`.

`cdsm_init` prend ~0,3 s (étirement Argon2id du token) et retourne `NULL` en
laissant le motif dans le fichier `.err`.

## Architecture

- `src/` : code source principal
- `include/` : headers publics
- `build/` : fichiers générés

## Gestion dynamique des nœuds
La bibliothèque gère désormais automatiquement les nœuds qui deviennent
injoignables. Le mécanisme fonctionne en trois étapes :

1. **Suivi des échecs de connexion** – À chaque diffusion (`broadcast_shm_to_cluster`),
   si `establish_connection()` échoue, le champ `fail_count` du pair est incrémenté
   (`cdsm_peers_record_failure`) ; un succès le remet à zéro.
2. **Seuil de purge** – Quand `fail_count` atteint `CDSM_IP_PURGE_THRESHOLD`
   (3 tentatives consécutives), l'IP est retirée de la table des pairs
   (`cdsm_peers_purge_locked`). Le nœud n'est plus contacté. Il réapparaît au scan
   suivant s'il est de nouveau joignable.
3. **Purge lors du scan** – Après chaque `update_ips()` (scan réseau), les pairs
   absents de la nouvelle liste sont retirés (`cdsm_peers_prune_after_scan`). Cela évite
   de conserver des nœuds qui ne sont plus présents sur le réseau. Un scan **vide**
   (aucune sonde n'a abouti, y compris la sonde locale) est traité comme transitoire :
   la table est conservée, sinon un hoquet réseau ferait basculer le nœud en mode solo
   et purgerait tous ses pairs.

Ces mécanismes vivent dans `peers.c` : la table `cdsm_peers` a remplacé un trio de
tableaux parallèles (`open_ips` / `ip_infos` / `cdsm_token_fail_counts`) qui
pouvaient se désynchroniser — un index calculé sur l'un appliqué à l'autre
incriminait le mauvais nœud. Les compteurs sont désormais portés par l'entrée de
pair elle-même. Appel : `refresh_dsm.c` (échecs de diffusion), `scanlan.c` (purge
après scan).

## Programmes de test

Trois exécutables de démonstration sont fournis dans `src/` et compilés avec la lib (`build/src/`). Ils utilisent tous le **même token, CIDR, port et la même structure partagée** (`cdsm_test_shared.h`), donc lance-les avec des paramètres cohérents sur tous les nœuds.

> Contrainte de co-location : sur une même machine, un cluster est identifié par le couple **(token, port de base)** — c'est ce que nomme le segment SHM (`/cdsm_shm_<empreinte-du-secret>_<port>`, R-12 : le token n'apparaît plus dans `/dev/shm`) ; le port détermine `port`, `port+1` (handshake) et `port+2` (jeton). Deux processus cdsm peuvent donc tourner sur la **même machine** s'ils visent des **clusters distincts** : token différent **et** port de base différent (espacé d'au moins 3). Avec le même token (SHM partagée) ou des ports qui se chevauchent → collision.
>
> À ne pas confondre avec l'identité **réseau** du cluster : depuis le protocole v4 (secret étiré ; v5 ajoute l'AAD du header ; v6 l'arbre de clés et les sessions éphémères ; v7 l'étirement Argon2id), le secret de cluster dérive du triplet **(token, réseau, port)**. Deux nœuds doivent avoir les trois valeurs alignées pour se reconnaître ; les fichiers de log sont nommés d'après un hash du secret, jamais d'après le token.
>
> Deux limites à connaître :
> - Un **même processus ne pilote qu'un seul cluster** : la lib utilise des variables globales (`token`, `port`, `cdsm_peers`, `cdsm_current_instance`…), donc un seul `cdsm_init` actif par processus.
> - Les **programmes de test** ci-dessous figent le token (`CDSM_TEST_TOKEN`) : même sur des ports différents, deux d'entre eux sur une même machine partageraient le même segment SHM. Pour les tests tels quels, on lance donc un seul de ces programmes par machine.
>
> En cas de conflit de port (autre processus cdsm déjà sur ce port) ou d'absence d'IP locale dans le CIDR, `cdsm_init` **échoue rapidement** en retournant `NULL`, avec un message explicite dans le fichier de log `.err`.
>
> **Migration R-12 (nom du segment)** : le nom est dérivé d'une empreinte du secret étiré. Les segments créés par une version antérieure (`/cdsm_shm_<token>_<port>`) ne sont plus reconnus ni supprimés par `cdsm_cleanup` : les retirer manuellement (`rm /dev/shm/cdsm_shm_*`) avant un déploiement, ou redémarrer la machine. Un second `cdsm_init` tant que l'instance vit est refusé : appeler `cdsm_cleanup` d'abord.

### `sample`

Démo minimale historique. Incrémente un compteur dans la SHM au fil des appuis sur Entrée.

```sh
./sample <cidr> <port>
```

### `cdsm_view` — moniteur live (lecture seule)

Rejoint le cluster, n'écrit jamais, et affiche le contenu de la SHM rafraîchi ~3×/s (version globale, dernier writer, message, compteurs par writer). Arrêt par `Ctrl-C`.

```sh
cdsm_view <cidr> <port>
# ex:
./cdsm_view 192.168.0.0/24 9050
```

| Paramètre | Obligatoire | Description |
|-----------|-------------|-------------|
| `cidr` | oui | Plage réseau scannée, ex. `192.168.0.0/24`. |
| `port` | oui | Port cluster (handshake sur `port+1`, jeton sur `port+2`). |

### `cdsm_node` — client read/write

Client de test paramétré par un *writer id*. Chaque écriture incrémente `version` (global), `slot[writer_id]`, et met à jour `last_writer` + `message`.

```sh
cdsm_node <cidr> <port> <writer_id> [auto <n> <delay_ms>]
# ex interactif (writer id=1):
./cdsm_node 192.168.0.0/24 9050 1
# ex auto (20 écritures, une toutes les 500 ms):
./cdsm_node 192.168.0.0/24 9050 2 auto 20 500
```

| Paramètre | Obligatoire | Défaut | Description |
|-----------|-------------|--------|-------------|
| `cidr` | oui | — | Plage réseau, ex. `192.168.0.0/24`. |
| `port` | oui | — | Port cluster. |
| `writer_id` | oui | — | Entier dans `[0, 7]` (taille `CDSM_TEST_SLOTS`). Détermine le `slot[]` incrémenté. |
| `auto` | non | — | Active le mode automatique (sinon interactif). |
| `n` | non | 10 | Nombre d'écritures en mode auto. |
| `delay_ms` | non | 1000 | Délai entre écritures (ms) en mode auto. |

Commandes du mode interactif (taper la lettre puis Entrée) :

- `w` → écrire (incrémente `version` et `slot[writer_id]`, met à jour `message`/`last_writer`)
- `r` → lire et afficher l'état courant
- `q` → quitter

### Exemple de topologie (4 machines)

```sh
# Machine A (observateur)
./cdsm_view 192.168.0.0/24 9050
# Machines B / C / D (writers)
./cdsm_node 192.168.0.0/24 9050 1
./cdsm_node 192.168.0.0/24 9050 2
./cdsm_node 192.168.0.0/24 9050 3
```

Pense à ouvrir `port`, `port+1` et `port+2` (ex. `9050-9052/tcp`) dans le pare-feu de chaque nœud. Le token de test est défini en dur dans `cdsm_test_shared.h` (`CDSM_TEST_TOKEN`).

## Configuration

Parametres principaux a l'initialisation (`cdsm_init(token, cidr, port, shm_size)`):


| Parametre | Description | Exemple |
|-----------|-------------|---------|
| token | Secret logique du cluster. **N'est jamais lui-même un matériau de vérification** : il est étiré au `cdsm_init` en un secret de 32 octets (`Argon2id`, m=64 MiB, t=3, p=1) dont dérivent handshake, clé/IV et HMAC du jeton. Sert aussi à nommer la SHM. Non vide, **200 caractères max** (sinon `cdsm_init` retourne `NULL`). | `MyClusterSecret42!` |
| cidr | Plage reseau scannee pour decouvrir les pairs. **Entre dans le sel du KDF** (réseau normalisé, masque inclus) : le `cidr` doit désigner le même réseau sur tous les nœuds, sinon les secrets diffèrent et le handshake rejette. | `192.168.1.0/24` |
| port | Port principal des snapshots SHM. Le handshake ecoute sur `port+1`, le jeton sur `port+2`. **Entre aussi dans le sel du KDF** : même token mais port différent = clusters distincts. Doit être dans **[1, 65533]** pour que `port+1` et `port+2` tiennent dans `[1, 65535]` (sinon `cdsm_init` retourne `NULL`). | `9000` |
| shm_size | Taille du segment partage (octets). Doit être dans **[1, `CDSM_MAX_PLAIN_SIZE`]** (256 Mio par défaut) : une taille nulle ne se décompresse pas, et au-delà la couche crypto refuse chaque diffusion. Hors bornes, `cdsm_init` retourne `NULL`. | `sizeof(struct memvars)` |

Ports utilises:

- `port`        : listener snapshots (SHM updates)
- `port+1`      : handshake (nonce + SHA256 sur le secret) pour filtrage cluster
- `port+2`      : passage du jeton logique

Derivation du secret de cluster (au `cdsm_init`, une seule fois) :

```
secret = Argon2id(token, sel, m=64 MiB, t=3, p=1)   # 32 octets
sel    = "cdsm-kdf-salt:v2:" + CIDR normalise + ":" + port
```

Le sel est **public et déterministe** (identique sur tous les nœuds, propre à
chaque cluster) : il sépare les clusters, il ne protège rien. L'étirement est
fait au démarrage et **jamais par handshake** — le scan sonde chaque IP du CIDR,
un KDF lent par handshake casserait la découverte. Coût : ~0,4 s au démarrage.
Si le token ressemble à un mot de passe humain (moins de 16 caractères, ou
moins de 24 avec moins de 3 classes de caractères), `cdsm_init` journalise un
`LOG_WARN` — l'étirement ralentit le brute-force, il ne rend pas un token faible
sûr.

Chiffrement des données (AES-256-GCM, protocoles v6 à v9 — les labels HKDF
restent `cdsm-frame-*-v6`, la construction n'a pas changé) :

- A chaque transfert, un nonce aleatoire de 16 octets est genere (RAND_bytes)
- Les materiaux cle et IV sont derives du nonce par **HKDF-SHA256** (RFC 5869),
  sel = nonce, IKM = **la cle de session du destinataire** (X25519 ephemere,
  voir [Handshake de decouverte](#handshake-de-decouverte-et-filtrage-token)),
  un label distinct par sortie :
  - `cle AES-256 (32 o) = HKDF(session, nonce, "cdsm-frame-key-v6")`
  - `IV GCM (12 o)      = HKDF(session, nonce, "cdsm-frame-iv-v6")`
- La compression zlib est faite **une seule fois** par diffusion ; le
  chiffrement est refait **par destinataire**, avec sa cle de session. Un
  snapshot ne peut donc pas etre rejoue vers un autre pair.
- Les deux materiaux sont **independants** (l'ancien schema faisait
  `IV = cle[0..11]`, faute corrigee en protocole v3)
- Le nonce est transmis dans le header du bloc (`epoch(8) | orig_size(4) | cipher_size(4) | nonce(16) | cipher+tag`)
- L'authenticite est assuree par le tag GCM (16 octets, inclus dans cipher_size) ; depuis le protocole v5, `epoch` et `orig_size` sont aussi authentifiés en AAD.
- Depuis le protocole v8, le plaintext décompressé porte un payload interne (`include/cdsm_delta.h`) : `0` = snapshot plein (`[0][SHM]`), `1` = delta incrémental (`[1][base_epoch u64][base_crc32 u32][nb_patchs u32]` puis patchs `{offset u32, len u32, octets}`). L'émetteur n'envoie un delta que s'il est strictement plus petit qu'un plein, que tous les pairs ont reçu la frame précédente et hors mode merge (`cdsm_set_merge_fn`) ; après un échec, un plafond de `CDSM_DELTA_MAX_STREAK` (8) deltas consécutifs ou un delta trop gros, il repart en plein. Le récepteur ne l'applique que si le CRC32 de sa SHM locale égale `base_crc32` (sinon rejet tracé, état inchangé).
- Depuis le protocole v9, au-delà de `CDSM_FRAG_CHUNK_SIZE` (64 Kio), le payload interne est découpé en fragments (`kind=2`, en-tête `{index u32, total u32, total_len u32, offset u32}` + tranche) : chaque fragment est compressé puis chiffré dans sa propre trame (nonce et clé de session distincts, même `epoch`/`orig_size`/AAD), et réassemblé par IP source côté récepteur (abandon si l'epoch change, TTL 30 s, 8 assemblages concurrents max). En dessous du seuil, une seule trame (format v8 inchangé).

Variables d'environnement du scan reseau (implementees):

| Variable | Defaut | Role |
|----------|--------|------|
| `CDSM_SCAN_WORKERS` | `64` | Taille du pool de threads de scan. Le scan utilise un nombre fixe de workers qui se partagent la plage d'adresses, au lieu d'un thread par IP. |
| `CDSM_SCAN_MAX_HOSTS` | `1024` | Garde-fou: nombre maximum d'adresses scannees (~ /22). Au-dela, le scan est refuse avec un log d'erreur (evite l'explosion sur /16 ou /8). |
| `CDSM_CONNECT_TIMEOUT_MS` | `800` | Timeout (ms) du `connect()` non bloquant utilise pour toutes les connexions sortantes : sonde de scan (handshake sur `port+1`), diffusion des snapshots et passage de la file `pending_init`. Empeche un hote injoignable de bloquer un worker ou la diffusion sur le timeout SYN du noyau. Les timeouts send/recv sont alignes (plancher 5 s pour ne pas tronquer un transfert legitime). |
| `CDSM_HS_RATE_MAX` | `6` | Quota de reponses du handshake **par IP source** et par fenetre. Au-dela, la connexion est acceptee puis fermee sans reponse (D-13, limite de debit). `0` desactive la limite. |
| `CDSM_HS_RATE_WINDOW` | `10` | Largeur (s) de la fenetre fixe du quota handshake. Un noeud legitime sonde chaque pair une fois par scan (10 s) : 6 / 10 s laisse six fois la marge nominale. |
| `CDSM_HS_READ_TIMEOUT_MS` | `2000` | Deadline **absolue** (ms) de lecture d'une requete handshake, fixee a l'accept(). Un client slowloris est ferme a l'echeance ; plusieurs connexions (max 16) sont servies concurremment par la boucle `poll()`. |
| `CDSM_SESSION_TTL_MS` | `30000` | Duree de vie (ms) d'une cle de session avant renouvellement par le scan suivant. |
| `CDSM_SESSION_GRACE_MS` | `10000` | Duree (ms) pendant laquelle l'ancienne cle reste acceptee en reception, pour absorber deux handshakes simultanes dans les deux sens. |

Notes:

- Les valeurs invalides ou inferieures au minimum (1) retombent silencieusement sur la valeur par defaut.
- `CDSM_HS_RATE_MAX=0` desactive explicitement la limite de debit du handshake.
- Le nombre effectif de workers est plafonne au nombre d'adresses de la plage.

Variables d'environnement (futures possibles, non encore implementees):

- `CDSM_PRESERVE_SHM=1` : ne pas zeroiser la SHM a l'init
- `CDSM_SCAN_INTERVAL=SECONDS` : ajuster frequence scan reseau (actuellement fixe a 10s)
- `CDSM_LOG_LEVEL=...` : filtrer niveaux de logs
- `CDSM_DISABLE_COMPRESSION=1` : desactiver compression si payload petit

Bonnes pratiques:

- Choisir un token **aleatoire** : `openssl rand -hex 32`. En dessous de 16
  caracteres (ou de 24 avec moins de 3 classes de caracteres), `cdsm_init`
  emet un `LOG_WARN` : l'etirement Argon2id ralentit le brute-force hors-ligne,
  il ne rend pas un mot de passe humain sur.
- Longueur du token bornée à 200 caractères (au-delà, `cdsm_init` refuse l'initialisation).
- Eviter de partager le meme token entre environnements (prod vs test) — le sel
  du KDF ne distingue **que** le réseau et le port, pas l'environnement.
- Changer le token (ou le masque du CIDR, ou le port) impose de **redemarrer
  tous les nœuds du cluster** : le secret de cluster en dérive, un nœud qui
  garde l'ancien réglage est rejeté au handshake.
- Maintenir `cidr` le plus restreint possible (limite surface scan) : la plage est de toute facon bornee par `CDSM_SCAN_MAX_HOSTS`.


## Flux d'initialisation des nouveaux noeuds

Lorsqu'un nouveau nœud rejoint le cluster, il doit recevoir l'état courant de la mémoire partagée (SHM) pour être cohérent. Le processus combine désormais un SCAN INITIAL SYNCHRONISÉ (effectué dans `cdsm_init`) puis des scans périodiques parallèles. L'objectif est de réduire la latence décisionnelle (savoir rapidement si l'on est seul ou IP minimale) et d'éviter des envois précipités ou redondants.

### Etapes

1. Scan initial synchronise (NOUVEAU)
   - Exécuté une seule fois dans `cdsm_init` juste après le lancement des threads.
   - Remplit immédiatement `cdsm_peers` / `cdsm_peer_count` et marque `first_scan_done=1`.
   - Permet d'éviter d'attendre un cycle complet du scan périodique (~10 s) avant de savoir si l'on est seul.
2. Scan reseau periodique (`update_ips`)
   - Continue ensuite son cycle (10 s) pour détecter arrivées / départs.
   - Construit / maintient la liste triée d'IP (`cdsm_peers`).
   - Nouvelles IP: désormais ENFILEES SYSTEMATIQUEMENT dans `pending_init` (même si la SHM locale est encore vide) pour déclencher l'envoi d'un snapshot vide.
   - Sur un nœud entrant : il n'enfile pas les autres (il attend d'être initialisé).
3. File d'attente (`pending_init`)
   - Stocke les IP des nœuds à synchroniser.
   - Pas de duplication (filtrage interne).
   - Pas d'ajout de l'IP locale.
4. Declenchement d'un flush
   - Le flush (envoi de la SHM ou d'un snapshot vide) se produit quand le nœud détient le jeton (ou immédiatement si déjà détenteur à la découverte, via flush direct).
   - Tant qu'aucune mutation « significative » n'a eu lieu (SHM entière zéro), un snapshot INITIAL VIDE est envoyé à chaque nouveau nœud ajouté.
   - Dès qu'au moins un octet change, les prochains flush contiennent la SHM réelle.
5. Snapshot securise
   - La SHM est copiée sous verrou (`cdsm_shm_lock`, mutex robust du segment), puis envoyée en TCP aux nouveaux nœuds.
   - Chaque diffusion réussie retire l'IP de la file; en cas d'échec, l'IP reste pour une tentative future.
6. Circulation continue du jeton
   - Même en absence de changements locaux, le jeton circule régulièrement pour permettre à d'autres nœuds de flusher leur file.

### Pourquoi envoyer desormais un snapshot vide ?

Pour éviter qu'un nœud secondaire reste indéfiniment bloqué dans `cdsm_init` tant que le producteur principal n'a pas encore écrit. Le coût réseau d'un snapshot vide compressé/chiffré est négligeable.

### Conditions d'envoi initial

Cas SHM vide :

- Chaque nouveau nœud découvert est immédiatement enfilé et recevra un snapshot vide au premier flush (jeton détenu ou rotation).

Cas SHM non vide :

- Envoi normal du contenu (compressé + chiffré) quand le jeton est détenu.

Le nœud entrant n'essaie jamais d'initialiser les autres : il attend passivement.

### Resume visuel (mis a jour)

```text
SCAN INITIAL (cdsm_init) -> première liste cdsm_peers
   |
   v
Scan périodique -> (nouvelle IP ?) -> enqueue pending_init (toujours, même SHM vide)
               | (jeton détenu)
               +--> flush (vide ou plein)
               | (sinon)
               v
          attente rotation jeton -> flush différé
```

### Robustesse et extensions possibles

- Retenter N fois puis purger les IP injoignables.
- (Fait) Les trois listeners (données, handshake, jeton) bornent leur lecture : une connexion muette ne gèle plus un thread unique. Le listener de données borne aussi son allocation à la taille de la SHM locale (+ marge de diagnostic D-14).
- (Fait) AES-GCM avec authentification intégrée a remplace CBC+CRC32 ; le nonce aleatoire est transmis inline dans le header.
- Compresser conditionnellement seulement au-delà d'un seuil.
- Thread dédié pour le flush afin de désengorger la boucle DSM si latence réseau élevée.
- Versionnement (implémenté) : chaque diffusion inclut un numéro d'epoch croissant, permettant d'ignorer une initialisation tardive ou obsolète.
- Option future : header "magic|version" pour compat ascendante.

## Versionnement et Epoch

Un champ `shm_epoch` (64 bits) suit l'évolution logique de la mémoire partagée.

Principes :

- Initialisé à 1 lors de `cdsm_init`.
- Incrémenté juste avant chaque diffusion due à une modification détectée (CRC différent) par le producteur du changement.
- Header enrichi : `epoch | orig_size | cipher_size | nonce(16) | data_compress+chiffre+tag`.
- À la réception :
  - Si `incoming_epoch > local` → acceptation.
  - Si `incoming_epoch == local` ET la SHM locale n'est pas encore initialisée (`shm_initialized == 0`) → acceptation d'un snapshot (même epoch) pour lever le blocage.
  - Sinon → ignoré.

### Avantages

- Évite la régression de l'état quand un flush d'initialisation arrive après des mises à jour plus récentes.
- Un snapshot reçu n'est **pas** re-diffusé : son CRC est mémorisé (`remote_crc`) et `update_dsm` ne le traite pas comme une mutation locale (R-10). L'epoch ne gonfle plus d'un broadcast par récepteur.
- Compatible avec futures optimisations (diffs incrémentaux, compression sélective).

### Limites actuelles


- Pas de gestion de rollback ni de saut d'epoch explicite.
- Intégrité : tag GCM (16 octets) — authentification du bloc chiffré, plus l'AAD `epoch|orig_size` du header (v5).
- Pas d’anti-rejeu dédié (l’epoch monotonique couvre les cas simples).
- Le **payload SHM** n'est pas sérialisé : les nœuds doivent partager endianness et layout applicatif, même si le header de trame est LE explicite (R-11).

Blocage dans `cdsm_init` (MISE À JOUR) :

- Les nœuds non minimaux attendent un snapshot (vidé ou plein) OU qu'une mutation locale survienne (s'ils deviennent producteurs), OU qu'ils soient confirmés seuls (après first_scan).
- L'IP minimale peut continuer sans snapshot mais ne se marque plus `initialized` tant qu'aucune mutation locale n'a eu lieu (évite de bloquer l'acceptation d'un snapshot égal provenant d'un pair tardif).
- Une mutation locale en mode solo incrémente immédiatement l'epoch et marque la SHM initialisée (source d'état pour futurs arrivants).

## Reinitialisation proactive de la SHM

Au tout début de `cdsm_init` (immédiatement après le `mmap` du segment POSIX), la zone
est désormais remise à zéro via `memset(...,0)`. Objectif :

- Éviter de relire des valeurs résiduelles laissées par un processus précédent mort
   brutalement (kill -9, crash) sans passage par `cdsm_cleanup`.
- Garantir qu'un nœud redémarré démarre d'un état propre et appliquera ensuite le
   snapshot reçu (si d'autres nœuds existent) ou deviendra la source initiale s'il est
   seul ou IP minimale.

Impact :

- Un nœud redémarré ne « ressuscite » pas des données obsolètes localement.
- Si plusieurs nœuds redémarrent simultanément (sans persistance externe), l'état repart proprement de zéro.

Edge cases / Limitations :

- Pas de mode "préserver contenu local" actuel (option future : variable d'environnement
   `CDSM_PRESERVE_SHM=1`).
- Si une optimisation future de "diffs" est ajoutée, s'assurer qu'un snapshot complet
   est bien rejoué après un reset.

Bonne pratique : toute application qui s'attend à retrouver un état précédent devrait
gérer une persistance externe (fichier, base) puis réinitialiser/modifier la SHM après
restauration applicative.

## Gestion du jeton

- Élection initiale : l'IP minimale (**ordre numérique**, plus lexicographique) obtient le jeton si plusieurs pairs sont présents.
- Rotation : envoi point-à-point sur le port `port+2` TCP.
- Authentification : le passage du jeton est signé. Le détenteur envoie `nonce[16] + HMAC-SHA256(clé = K_token, msg = nonce)` tronqué à 16 octets (33 octets au total avec l'octet de type `'1'`). Le receveur recalcule le HMAC et compare en temps constant (`CRYPTO_memcmp`) ; un jeton mal signé est rejeté sans être acquis. La clé est une sous-clé du secret étiré, **jamais le token brut** : le HMAC capturé ne se teste plus qu'au prix d'un Argon2id par candidat.
- Utilisation : sérialise les flushs et diffusions.
- Tri numérique des IP en place (10.0.0.9 avant 10.0.0.10), pour une élection intuitive.
- Saut IP morte : lors de l'envoi, si la connexion échoue, on essaie l'IP suivante jusqu'à un tour complet. Le `connect()` est non bloquant et borné par `CDSM_CONNECT_TIMEOUT_MS` (plus de connect bloquant avec `SO_SNDTIMEO`).
- Backoff de jeton : un pair dont `token_fail_count` atteint `CDSM_IP_PURGE_THRESHOLD` est sauté jusqu'au prochain scan qui le revoit (le scan remet ce compteur à zéro). Les échecs de diffusion (`fail_count`) sont, eux, préservés d'un scan à l'autre pour que le seuil de purge reste atteignable quand seul le port de données est filtré.
- Compteurs d'échec : portés par `cdsm_peer_t` et **journalisés** à chaque échec (« N échecs consécutifs »).

- Ré-élection passive (NOUVEAU) : si aucune réception de jeton pendant un délai (10s) et que le nœud est IP minimale, il se réattribue le jeton.

## Handshake de decouverte et filtrage token

Afin d'empêcher qu'un nœud lancé avec un token différent apparaisse dans la topologie (`cdsm_peers`), un handshake léger d'authentification symétrique a été ajouté.

Principe (port découverte sécurisé = `port+1`):

1. Le thread `handshake_listener` écoute sur TCP `IP_locale:(port+1)` — sur
   l'IP locale du cluster uniquement, **jamais sur `INADDR_ANY`**. Même
   contrainte que le listener de snapshots. Voir [Auto-enregistrement sur
   alias](#auto-enregistrement-sur-alias-locaux).
2. Le nœud scanne en se connectant sur `(port+1)` (au lieu de l'ancien simple connect sur `port`).
3. Le client envoie, en protocole v6/v7 (format inchangé en v7) :
   `[u32 version=6][eph_c 32][nonce_c 16][iid_c 16][tag_c 32]` (100 o), où
   `eph_c` est une clé publique X25519 éphémère et
   `tag_c = HMAC-SHA256(K_hs, "cdsm-hs-c6" ‖ LE32(version) ‖ eph_c ‖ nonce_c ‖ iid_c)`.
   La version est vérifiée d'abord : un nœud de protocole différent est rejeté
   ici, explicitement, et non pas silencieusement côté déchiffrement.
4. Le serveur **vérifie `tag_c` avant toute réponse**. S'il est valide, il
   répond `[eph_s 32][iid_s 16][tag_s 32]` (80 o), avec
   `tag_s = HMAC-SHA256(K_hs, transcript complet)`. Un client sans PSK
   n'obtient rien : plus d'oracle pour un non-membre.
5. Les deux côtés calculent `ss = X25519(eph_priv, eph_pair)` puis la clé de
   session : `HKDF-SHA256(salt=nonce_c, IKM=ss, info="cdsm-session-v6" ‖ iid_c ‖ iid_s)`.
   Les clés éphémères et le secret partagé sont effacés immédiatement.
6. Le client vérifie `tag_s` en temps constant. Si tout est valide, l'IP est
   retenue et la session est stockée (courante + précédente, TTL 30 s) ; sinon
   l'IP est ignorée. L'`iid` du pair est retenue en plus : c'est elle qui rend
   visible un redémarrage survenant entre deux scans (le pair garde son IP,
   change d'`iid`).

Chaque pair de nœuds dispose ainsi d'une clé de session éphémère qui chiffre
**ses** snapshots : la diffusion compresse une fois et chiffre une fois par
destinataire (`refresh_dsm.c`, flush `pending_init`). Un snapshot reçu d'une IP
sans session valide est rejeté (compteur `trames_sans_session`).

Avantages:

- Le token ne transite jamais, en clair ni en digest directement testable : ce qui
  circule est un hash du secret étiré.
- Un échantillon capturé (handshake, frame, HMAC du jeton, nom de fichier de log)
  ne se vérifie plus en un SHA-256 par candidat : **un Argon2id (64 MiB, 3 passes)
  par candidat**. Un dictionnaire qui tombait en quelques secondes sur GPU est devenu
  impraticable sur un token correct.

Limitations / Securite:

- Le serveur **vérifie le tag client avant de répondre** : un client qui ne
  connaît pas la PSK n'obtient aucune réponse. Il n'y a donc plus d'oracle
  handshake pour un non-membre ; le quota par IP source
  (`CDSM_HS_RATE_MAX` / `CDSM_HS_RATE_WINDOW`, 6 / 10 s par défaut) reste une
  protection anti-flood, pas une barrière cryptographique.
- **Forward secrecy** : la clé de session vient d'un X25519 éphémère, détruit
  après dérivation. La compromission ultérieure du token ne déchiffre pas les
  snapshots déjà capturés. Limite : un porteur du token pendant la session peut
  toujours s'authentifier pour le trafic **futur** ; il n'y a ni identité par
  nœud ni révocation individuelle.
- **Séparation de domaine** : le secret étiré ne sert plus directement. Trois
  sous-clés HKDF (`K_hs`, `K_token`, `K_name`) portent les usages preuve
  handshake, HMAC jeton et noms de logs/segment.
- Le sel du KDF est **public** (réseau + port observables) : il sépare les
  clusters, il n'ajoute aucun secret.
- **Rejeu d'un hello valide (HS-2, résidu assumé)** : le serveur ne mémorise
  pas les `nonce_c`/`eph_c` déjà vus. Rejouer un `tag_c` capturé depuis une
  autre IP source déclenche un X25519 et enregistre une session que
  l'attaquant **ne peut pas dériver** (il lui manque l'éphémère privé client,
  détruit après le handshake) : ni déchiffrement ni usurpation. Seul effet :
  rotation de la table de 256 sessions en attaque **distribuée** (une IP = un
  emplacement) et coût X25519. Fermer ce résidu demanderait une confirmation
  de clé client (échange supplémentaire, bump de protocole).
- Pas de canal chiffré (TLS) — un MITM peut forcer des nonces contrôlés pour
  collecter des équations ; il ne peut pas produire de tag valide sans la PSK.

Recommandations:

- Token **aléatoire** (`openssl rand -hex 32`). L'étirement ralentit le
  brute-force, il ne répare pas un token faible.
- Evolution future : KDF à mémoire dure (Argon2id) et/ou TLS mutuel (identité
  par nœud, révocation). La forward secrecy des snapshots est en place depuis
  v6 ; l'authentification reste une PSK partagée. Argon2id (v7) durcit le coût hors-ligne.
  (L'ancienne idée « remplacer SHA256 par HMAC(nonce, K) » **n'aurait rien
  apporté** : un HMAC reste une primitive rapide, donc bruteforcable à vitesse
  maximale. C'est l'étirement lent du token qui ferme l'oracle, pas le choix du
  MAC.)

Compatibilite:

- `CDSM_PROTO_VERSION` vaut **9**. Deux nœuds de versions différentes se rejettent
  au handshake avec un log explicite : **la montée est à coordonner sur tout le
  cluster** (v1 → v2 : iid au handshake ; v2 → v3 : HKDF clé/IV ; v3 → v4 : secret
  étiré ; v4 → v5 : header crypto authentifié en AAD GCM ; v5 → v6 : arbre de
  clés, handshake ECDHE-PSK X25519, snapshots par session ; v6 → v7 : Argon2id
  et sel de KDF v2 ; v7 → v8 : payload interne de snapshot préfixé par un octet
  de type — `0` = plein (SHM complète), `1` = delta {base_epoch, base_crc32,
  patches offset/len} ; header externe et AAD inchangés, capacité de
  décompression `orig_size + 1` ; v8 → v9 : fragmentation au-delà de 64 Kio,
  payload interne de type `2` {index, total, total_len, offset, chunk}). OpenSSL **≥ 3.2** est requis (X25519 et
  Argon2id dans le provider par défaut).
- Versions anterieures (sans listener handshake) ne seront plus decouvertes.
- Le scan continue d'utiliser le port cluster original pour le trafic SHM; seul le filtrage passe par `(port+1)`.

### Auto-enregistrement sur alias locaux

Le listener de handshake écoute sur l'IP locale du cluster, pas sur
`INADDR_ANY`. Ce n'est pas un détail : avec un bind large, le listener
répond sur **toute adresse locale routable du CIDR**, dont l'intégralité de
`127.0.0.0/8` si le CIDR est un préfixe loopback. Le scan sondait ces
adresses, obtenait un handshake valide, et enregistrait le nœud comme son
**propre** pair — mesuré à 244 auto-enregistrements pour un nœud seul, le
nœud se diffusant ensuite sa SHM à lui-même.

Deux garde-fous, dont **seul le premier ferme réellement le trou** :

1. **Le bind sur l'IP locale.** Une liste d'alias ne suffit pas : sur
   loopback, `getifaddrs` ne déclare que `127.0.0.1` alors que tout le `/8`
   est routable, donc aucune liste d'adresses locales ne peut le savoir.
2. **L'exclusion des alias locaux du scan** (`scanlan.c`). Défense en
   profondeur : garantit qu'un nœud n'apparaît dans sa propre table que sous
   son IP canonique, même si un bind trop large réapparaît. La liste est
   plafonnée à 16 alias ; au-delà, le log le signale (`[liste tronquee]`)
   et le filtre ne s'applique plus — sans conséquence, puisque le bind
   reste la coupure effective.

L'IP locale canonique reste volontairement dans la table : `cdsm_peer_count >= 1`
signifie « moi, et peut-être d'autres », et l'election du detenteur du jeton
en depend. Ce sont les **alias** qui sont ecartes. Le scenario de test `S7`
couvre ce cas (deux adresses dans le CIDR, un seul noeud).

## Architecture du scan reseau

Le scan de decouverte (`scanlan.c`, fonction `generate_ips`) repose sur un **pool de threads borne** plutot qu'un thread par adresse.

Principe:

1. Le CIDR est parse proprement (adresse reseau + nombre d'adresses calcules via masque).
2. Un garde-fou refuse les plages trop larges (> `CDSM_SCAN_MAX_HOSTS`, defaut 1024 ~ /22) avec un log d'erreur, evitant l'explosion de ressources sur un /16 ou /8.
3. Un nombre fixe de workers (`CDSM_SCAN_WORKERS`, defaut 64) se partage la plage via un index partage protege par mutex. Le nombre de workers est plafonne au nombre d'adresses.
4. Chaque worker sonde une IP via un `connect()` **non bloquant** avec timeout (`CDSM_CONNECT_TIMEOUT_MS`, defaut 800 ms) sur `port+1`, puis effectue le handshake token. Une IP injoignable ne bloque plus le worker sur le timeout SYN du noyau (qui pouvait atteindre plusieurs dizaines de secondes).
5. Les IP validees sont collectees, puis triees (`qsort` numérique) par l'appelant.

Avantages vs ancienne approche (1 thread/IP):

- Consommation memoire et CPU bornee, independante de la taille de la plage.
- Scan nettement plus rapide grace au timeout de connexion court.
- Parsing CIDR correct pour tout prefixe (l'ancien calcul ne masquait que le dernier octet, faussant les prefixes < /24).

Configuration: voir le tableau des variables d'environnement dans la section [Configuration](#configuration).

## Schema election IP

Tri et sélection de l'IP minimale pour déterminer le détenteur initial du jeton.

```text
Input: cdsm_peers non triée (issue du premier scan)
Processus:
   1. Collecte des IP détectées (y compris locale)
   2. Filtre doublons
   3. Tri numérique croissant (comparaison des octets de l’adresse)
   4. IP minimale => détention implicite du jeton initial (has_jeton=1)

Cas dynamique:
   - Arrivée nouvelle IP > min : n'affecte pas le détenteur actuel.
   - Arrivée nouvelle IP < min : ne « préempte » pas immédiatement; le jeton circule selon ordre actuel.
   - (Future amélioration) Ré-ordonnancement ou ré-élection possible si besoin de stricte cohérence d'ordre.

Exemple:
   Découvert: [192.168.0.42, 192.168.0.5, 192.168.0.77]
   Trié:      [192.168.0.5, 192.168.0.42, 192.168.0.77]  (numérique)

Le tri est numérique (comparaison des adresses IPv4 en ordre réseau) : 5 < 42 < 77.
```

## Format header binaire

Structure envoyée avant le bloc chiffré+compressé.

```text
Offset  Taille   Champ           Description
0       8        epoch (LE)      Compteur logique 64 bits
8       4        orig_size (LE)  Taille du payload clair (avant compress+chiffre)
12      4        cipher_size(LE) Taille du bloc chiffré EGT (body + tag GCM 16 octets)
16      16       nonce           Nonce aleatoire 16 octets (sauce cle/IV)
32      N        EGT             Donnees compressees, chiffrees AES-256-GCM, + tag (16B)

Total header fixe: 32 octets.

Encodage: les champs `epoch`, `orig_size` et `cipher_size` sont écrits en
**little-endian explicite** (`cdsm_put_le32/64`), indépendamment de
l'architecture de l'émetteur (R-11). Le **payload SHM** n'est pas sérialisé :
il conserve la disposition mémoire de l'application, donc tous les nœuds d'un
cluster doivent partager **endianness et layout** (mêmes structs, mêmes
tailles/types). Un cluster mixte LE/BE fonctionne pour le header, pas pour les
données applicatives.

Authentification du header (R-25, protocole v5) : `epoch` et `orig_size` sont
passés à GCM en **AAD** (`cdsm_build_aad`, 12 octets LE). Les modifier invalide
le tag ; `cipher_size` est déjà couvert par la longueur du texte chiffré et le
contrôle structurel à la réception.

Derivation par transfert (HKDF-SHA256, RFC 5869; IKM = session du destinataire):
   cle AES-256(32B) = HKDF(sel=nonce, IKM=session, label="cdsm-frame-key-v6")
   IV GCM(12B)      = HKDF(sel=nonce, IKM=session, label="cdsm-frame-iv-v6")
   (cle et IV independants ; un chiffrement par destinataire, compression unique)

Pipeline emission:
   SHM -> copie -> compress(zlib) -> nonce=RAND(16) -> derive(key,iv)
        -> encrypt(AES-256-GCM, AAD=epoch|orig_size) -> EGT -> header + EGT -> send

Pipeline reception:
   recv -> header transport (magic/version/type/len/crc32) verifie par
        cdsm_recv_block : magic/version/type invalides ou CRC32 mismatch
        = rejet (EPROTO / EBADMSG), avant tout parsing du corps
        -> parse header -> valider tailles (cipher_size >= tag, == remaining)
        -> epoch logic -> derive(key,iv) a partir du nonce recu
        -> decrypt+auth (tag GCM, AAD epoch|orig_size) -> uncompress -> appliquer

Exemple hex (valeurs fictives):
   epoch=0x0000000000000005
   orig_size=0x00000100 (256)
   cipher_size=0x00000140 (320 = 304 body + 16 tag)
   nonce=DE AD BE EF ... (16 octets)
   Frame (hex) prefix:
      05 00 00 00 00 00 00 00 00 01 00 00 00 01 00 00 DE AD BE EF ...
      |<---- epoch ---->| |orig|      |cipher|         |<-- nonce

Pseudo-code parsing:
   # Le header de transport (magic, version, type, payload_len, crc32) est
   # consomme et VERIFIE par cdsm_recv_block() avant ce parsing ; un CRC32
   # invalide est rejete (EBADMSG). Ce controle detecte la corruption, il
   # n'authentifie pas : l'authentification vient du tag GCM plus bas.
   read(32) -> hdr
   epoch     = le64(hdr[0:8])
   orig_size = le32(hdr[8:12])      # taille SHM de l'emetteur
   if (remaining != cipher_size || cipher_size < 16) reject
   if (orig_size != shm_size_locale) reject + LOG_ERR "taille SHM incompatible"
       # verifie AVANT l'epoch et le dechiffrement : desaccord de taille =
       # erreur de deploiement, elle doit se voir, pas se resoudre en
       # troncature silencieuse (D-14)
   if (epoch > local_epoch) accept
   else if (epoch == local_epoch && !initialized) accept
   else if (epoch < local_epoch && !initialized) accept   # epoch locale alignee
   else ignore                      # epoch obsolete : protection anti-retour
   si accept: nonce -> derive(key,iv) -> decrypt GCM (echec si tag invalide)

Token:
   Jamais envoye. Jamais non plus materiau de verification : handshake,
   cle/IV et HMAC du jeton utilisent des sous-cles du secret etire (Argon2id)
   calcule localement au cdsm_init.
```

## Schema cycle du jeton

Diagramme montrant la rotation du jeton, l'utilisation pour les flushs init et la diffusion des mutations.

```text
Légende:
   [T]   thread détenteur du jeton actuellement
   {Q}   pending_init
   (*)   mutation détectée

Initialisation (plusieurs nœuds):
   IP triées numériquement -> jeton implicite commence chez IP minimale.

Boucle générale (vue abstraite):

      [T:update_dsm]         {Q vide?}   Mutation?   Action
      --------------------------------------------------------------
            oui (jeton)          non         non       -> Passe jeton (tour rapide)
            oui (jeton)          oui         non       -> Flush init (snapshots) puis passe jeton
            oui (jeton)          (any)       oui       -> Incr epoch, broadcast snapshot (puis flush init résiduelle), passe jeton
            non (pas jeton)      (any)       (any)     -> Attend (poll / condition interne)

Séquence rotation (N nœuds triés: A,B,C,...):
   A détient jeton -> actions -> envoi jeton à B -> B -> ... -> dernier -> renvoi à A.

Cas cluster=1:
   Jeton resté local (has_jeton=1). Diffusions seulement locales (epoch++) jusqu'à arrivée d'un pair.

Arrivée d'un nouveau nœud D:
   Découvert par scan d'un détenteur du jeton actuel ou futur.
   Ajout D -> {Q}. Prochain passage du jeton chez un nœud avec SHM non vide -> flush vers D.

Simultanéité mutation + pending_init:
   Priorité: (a) flush init avant de diffuser mutation si la mutation transforme la première version non vide? (selon impl actuelle flush puis mutation).
   Impl actuelle: flush pending_init juste avant l'envoi de la frame mutation (garantit que les nouveaux reçoivent soit snapshot vide, soit snapshot déjà à jour avant l'explosion d'epoch).

Protection contre starvation:
   Même sans mutation, le jeton tourne périodiquement (en fonction de la logique d'envoi du thread token) permettant de vider {Q}.

Échecs d'envoi de jeton:
   Si un pair unreachable -> prochain scan peut retirer l'IP; ré-essais simplistes actuellement.

Future amélioration:
   Ré-attribution basique en place : l'attente du jeton ré-évalue l'élection
   toutes les secondes (un nœud promu IP minimale reprend le jeton après la
   mort du détenteur) ; raffinement quorum / backoff encore à faire.
```

## Bonnes pratiques d'integration

- Toujours vérifier que la taille allouée correspond à la structure partagée réelle.
- Limiter les écritures fréquentes (pour éviter diffusion inutile si vous ajoutez plus tard une propagation sur changement).
- Instrumenter avec des logs conditionnels pour diagnostiquer les délais d'initialisation.

## Exemple simplifie de cycle

```text
// Après cdsm_init()
thread update_ips -> découvre 192.168.0.42 -> enqueue -> attend jeton
thread update_dsm -> détient jeton -> voit pending_init non vide & SHM non vide -> flush -> retire 192.168.0.42
```

## FAQ (extraits)

Q: Pourquoi mon nouveau nœud ne reçoit rien immédiatement ?
R: Soit la SHM est encore vide, soit le nœud qui vous a détecté n'avait pas le jeton au moment de la découverte. L'envoi interviendra lors d'un prochain passage du jeton.

Q: Et si la SHM ne change jamais ?
R: Chaque nouveau nœud recevra quand même un snapshot vide (non bloquant). Une écriture réelle (premier octet != 0) déclenchera l'incrément d'epoch et fige l'initialisation locale.

Q: Peut-on forcer un flush manuel ?
R: Une fonction utilitaire pourrait être ajoutée (ex: `cdsm_force_flush_pending()`), non implémentée actuellement.

Q: Pourquoi accepter un epoch égal ?
R: Uniquement pour lever le blocage initial d'un nœud encore non initialisé (`shm_initialized == 0`). Après initialisation, les epochs égales sont ignorées (protection contre relecture tardive ou duplication).

Q: Pourquoi accepter aussi un epoch **inférieure** quand on n'est pas initialisé ?
R: L'epoch initiale est tirée **aléatoirement sur 64 bits** à chaque `cdsm_init` (au lieu de l'ancienne valeur fixe `1`), pour qu'un nœud relancé ne revienne pas écraser l'état en place. Contrepartie : un nœud qui a tiré un grand epoch peut voir arriver un pair dont l'epoch est plus petite. Tant que `shm_initialized == 0`, on accepte donc aussi l'epoch inférieure (et on aligne l'epoch locale dessus) — sinon la synchronisation initiale dépendrait de l'ordre des tirages. Une fois initialisé, la règle redevient stricte.

Q: Deux nœuds peuvent-ils tirer le même epoch aléatoire ?
R: Probabilité 2^-64 par comparaison. C'est ce qui remplace l'ancien `epoch=1` fixe, dont la collision provoquait une divergence définitive et silencieuse.

Q: Pourquoi incrémenter l'epoch même quand on est seul ?
R: Pour garantir qu'un pair rejoignant plus tard avec une SHM vide ne supplantera pas un état déjà produit localement (monotonie stricte de l'epoch).

Q: Que se passe-t-il si deux nœuds démarrent simultanément sans écrire ?
R: Tous deux restent non initialisés jusqu'à ce que l'un écrive (ou qu'un snapshot vide circule depuis l'IP minimale). Le premier à écrire devient source.

## Schema global

Diagramme ASCII détaillé du cycle de vie: découverte, initialisation, mutation, diffusion, réception.

```text
Légende:
   [TH] thread interne   (update_ips / update_dsm / update_shm / token listener)
   (Evt) événement       (scan, mutation, réception, jeton)
   {Q}  file             pending_init

PHASE 1 : Démarrage
----------------------------------------------
Process A:
   cdsm_init()
      validations (token, CIDR) -> Argon2id du token -> secret de cluster (~0,3 s)
      pré-vol (IP locale dans le CIDR, ports base/+1/+2 libres)
      mmap + memset 0 SHM
      start threads (handshake, update_dsm, update_shm, update_ips, token_listener)
      (Scan initial synchronisé) -> cdsm_peers=[A] peer_count=1 first_scan_done=1
      Bloque en attente: pas snapshot, pas mutation, seul mais pas encore muté -> reste shm_initialized=0

Process B (plus tard):
   cdsm_init() -> scan initial -> cdsm_peers=[A,B] (sur B) peer_count=2
   B n'est pas IP minimale -> B attend snapshot (shm_initialized=0)

PHASE 2 : Découverte côté A (scan périodique)
----------------------------------------------
[TH update_ips A] scan -> voit B -> ajoute B à pending_init {Q}
[TH token / update_dsm A] reçoit jeton -> flush pending_init
   Cas SHM vide: envoie SNAPSHOT VIDE chiffré/compressé epoch=0 à B

PHASE 3 : Réception côté B
----------------------------------------------
[TH update_shm B] reçoit frame
   Header: epoch=0, crc OK
   Condition: epoch == local (0) & shm_initialized=0 -> accept
   Copie SHM (reste vide mais state officialisé) -> shm_initialized=1

PHASE 4 : Première mutation côté A
----------------------------------------------
Application écrit octet non nul -> update_dsm détecte changement
   A est seul détenteur du changement ->
      lock: shm_epoch++ (devient 1) ; shm_initialized=1
      broadcast frame epoch=1 aux pairs (dont B)

PHASE 5 : Mise à jour côté B
----------------------------------------------
Réception epoch=1 > local(0) -> accepte, remplace SHM, shm_epoch=1

PHASE 6 : Arrivée d'un Process C tardif
----------------------------------------------
C scan initial -> cdsm_peers=[A,B,C] ; C attend (non IP min) shm_initialized=0
Prochain jeton coté A ou B -> pending_init inclut C -> flush snapshot (epoch courant, ex 1)
C reçoit epoch=1 > 0 -> adopte directement l'état.

Cas mutation solo anticipé:
   Si A avait muté avant l'arrivée de tout pair:
      epoch serait passé de 0 -> 1 ; B rejoignant plus tard ne pourrait pas "écraser" A avec epoch=0.

Résumé flux concurrent:
   update_ips : peuple cdsm_peers et alimente {Q}
   update_dsm : détecte deltas, incrémente epoch, flush (après jeton)
   update_shm : reçoit snapshots, applique si epoch supérieur ou égal (condition init)
   token      : séquence les flushs

<a id="schema-protocole-reseau"></a>
## Schema protocole reseau

Diagramme du pipeline d'émission / réception d'un snapshot (compression + chiffrement + intégrité + décision d'acceptation).

```text
ÉMISSION (producteur)                                RÉCEPTION (consommateur)
----------------------                               -------------------------
Application écrit -> update_dsm détecte ->           Socket listener accepte connexion
   lock: shm_epoch++                                  recv() toutes les octets
   copie SHM protégée (lock)                          Extraire header minimal
   |                                                  |-- epoch (8 octets LE)
    |--> Buffer clair (plain)                          |-- orig_size (4 LE)
           compress(zlib) -> cbuf                        |-- cipher_size (4 LE)
           nonce = RAND(16)                               |-- nonce (16 octets)
           cle = HKDF(session,nonce,"cdsm-frame-key-v6")   |-- payload EGT (body+tag 16B)
           iv  = HKDF(session,nonce,"cdsm-frame-iv-v6")    Vérifier taille attendue
           encrypt (AES-256-GCM) -> EGT                    Session par IP source
           Construire frame:                              Si ACCEPT: derive(key,iv) depuis le nonce
              [epoch|orig|cipher|nonce|EGT]                    decrypt GCM (vérifie le tag)
           send(frame)                                                 decompress -> plain
                                                                                    lock -> memcpy SHM -> zero tail
                                                                                shm_initialized=1 si nouveau

Cas erreurs:
    - tag GCM invalide      => log rejet (intégrité/authentification)
    - size mismatch         => log paquet corrompu
                               (cipher_size != octets restants)
    - orig_size != shm_size locale => REJET journalisé « taille SHM incompatible »
                               (vérifié avant l'epoch et le déchiffrement : une
                               troncature silencieuse divergerait les layouts)
    - taille header < min   => log paquet trop court
    - epoch obsolète        => log ignoré

Garanties actuelles:
    - Monotonicité epoch (local increment sur mutation)
    - Protection lecture après crash (SHM zero init)
    - Confidentialité + intégrité + authentification (AES-256-GCM)
    - Nonce unique par émission (aleatoire, transmis inline)

Limites:
    - Pas d'anti-rejeu hors monotonie epoch
    - Pas de négociation algo (format figé)

<a id="glossaire"></a>
## Glossaire

Termes clés utilisés dans la bibliothèque.

- SHM (Shared Memory): Segment de mémoire partagé POSIX utilisé comme source d'état logique.
- Snapshot: Copie complète courante de la SHM envoyée à un nœud non initialisé (vide ou pleine).
- Flush: Action d'envoyer les pending init snapshots lorsque le jeton est détenu.
- Jeton (Token): Droit logique temporaire de diffuser des snapshots et de sérialiser certaines actions.
- Epoch: Compteur logique monotonique associé à l'état partagé, incrémenté avant diffusion d'une mutation.
- pending_init: File d'IP en attente de réception d'un snapshot initial.
- first_scan_done: Indique qu'au moins un scan réseau (initial ou périodique) a eu lieu.
- shm_initialized: Flag local confirmant qu'un snapshot (ou une mutation locale) a fixé l'état.
- Mutation significative: Toute écriture rendant au moins un octet de la SHM non nul (première transition hors « tout zéro »).
- tag GCM: Suffixe de 16 octets au bloc chiffré, authentifie le contenu (intégrité+auth) lors du déchiffrement.
- CRC32: Contrôle de redondance cyclique utilisé en local pour détecter une mutation de la SHM, et sur chaque trame de transport (`cdsm_recv_block`, rejet `EBADMSG`). Intégrité contre la corruption, pas authentification.
- Compression: Étape zlib appliquée avant chiffrement pour réduire la taille (et améliorer diffusion).
- Chiffrement: AES-256-GCM, clé (32 o) et IV (12 o) dérivés du nonce de transfert par HKDF-SHA256 à deux labels depuis la **clé de session du destinataire** — matériaux indépendants. Nonce 16 octets aléatoire transmis dans le header. L'AAD authentifie `epoch` et `orig_size` (v5).
- Secret de cluster: 32 octets dérivés du token par `Argon2id(token, sel = CIDR normalisé + port, m=64 MiB, t=3, p=1)` depuis v7 (PBKDF2 600 000 en v4-v6), calculés une fois au `cdsm_init`. Depuis v6 il n'est plus utilisé directement : trois sous-clés HKDF en sont dérivées (`K_hs` handshake, `K_token` jeton, `K_name` noms).
- iid (identité d'instance): 16 octets aléatoires tirés à chaque `cdsm_init` et échangés au handshake. Permet de détecter le redémarrage d'un pair qui a conservé son IP.
- Late joiner: Nœud qui arrive après que des mutations ont déjà eu lieu.
- Snapshot vide: Paquet d'initialisation dont le payload décompressé est entièrement nul (cas avant première mutation).
- Anneau logique: Ordre déterministe (tri lexical d'IP) utilisé pour circulation du jeton.
- Broadcast: Diffusion (actuelle point-à-point vers tous les pairs) d'un snapshot suite à une mutation.

<a id="troubleshooting"></a>
## Troubleshooting

Cas fréquents et résolutions.

```text
Symptôme: cdsm_init retourne NULL immédiatement
Cause possible:
   - Token NULL/vide ou > 200 caractères
   - CIDR NULL/vide, ou non parsable en `a.b.c.d/0-32`
   - Port hors [1, 65533] (port+1/port+2 doivent tenir dans [1, 65535])
   - shm_size nul ou > CDSM_MAX_PLAIN_SIZE (256 Mio)
   - Un port du cluster (port, port+1 ou port+2) est déjà utilisé sur la machine
     (autre processus cdsm sur le même port)
   - Une instance cdsm est déjà active dans ce processus (second init sans
     cdsm_cleanup)
   - Aucune IP locale ne correspond au CIDR fourni
Action:
   - Lire le fichier de log .err : message [cdsm_init] "Token ...", "CIDR NULL ou
     vide", "Port N invalide...", "shm_size...", "Etirement du token impossible
     (CIDR invalide...)", "Port N déjà utilisé..." ou "Aucune IP locale dans le
     CIDR ..."
   - Si le message dit qu'une instance est déjà active, appeler cdsm_cleanup()
     avant le nouveau cdsm_init()
     (les refus antérieurs à l'étirement du secret sont dans
     `libcdsmlog_unknown.log`, les autres dans `libcdsmlog_<hash-du-secret>.log`)
   - Corriger le token / le CIDR / changer de port / arrêter le processus concurrent
   - Vérifier l'interface/sous-réseau vs le CIDR passé à cdsm_init
   - Noter que `cdsm_init` prend ~0,3 s (étirement Argon2id du token) : ce délai est
     normal, ce n'est pas un blocage

Symptôme: cdsm_init semble bloqué indéfiniment
Cause possible:
   - Aucun snapshot reçu et pas de mutation locale
   - Pas encore de first_scan_done (si scan initial échoué)
Action:
   - Vérifier logs [cdsm_init] + forcer une mutation locale
   - Vérifier que le port token (`port+2`) est ouvert

Symptôme: epoch ne change jamais
Cause:
   - Aucune écriture significative (SHM toujours zéro)
Action:
   - Écrire un octet != 0
   - Vérifier update_dsm actif

Symptôme: « Echec déchiffrement/décompression » au réception
Causes:
   - Tag GCM invalide = clé différente sur l'émetteur et le receveur. Depuis v4 la
     clé dérive du triplet (token, réseau, port) : un **masque CIDR différent**
     (`/24` vs `/25`) ou un port différent suffit, même avec le même token.
   - Corruption réseau (plus rare : le tag rejette aussi, mais au hasard)
Action:
   - Vérifier que tous les nœuds ont le même token, le **même réseau/masque** et le
     même port de base
   - Noter que le CRC32 de la trame **est** vérifié à la réception
     (`cdsm_recv_block`, rejet `EBADMSG`) : c'est un contrôle d'intégrité
     contre la corruption, pas une authentification — celle-ci vient du seul
     tag GCM
Symptôme: Deux nœuds ne se voient jamais
Causes / logs à chercher:
   - « Protocole incompatible (recu vN, attendu vM) » : montée non coordonnée, un
     des deux nœuds n'a pas été mis à jour
   - « taille SHM incompatible » : `shm_size` différente selon les nœuds (rejet
     volontaire, voir D-14)
   - Secret différent (token, réseau ou port divergents) : le handshake ne renvoie
     tout simplement pas l'IP, sans message d'erreur côté demandeur
Action:
   - Aligner token / CIDR (masque inclus) / port / shm_size sur tous les nœuds
   - Vérifier que `port+1` (handshake) n'est pas filtré par le pare-feu

Symptôme: Nœud tardif reste avec SHM vide
Cause:
   - Producteur n'a pas encore flush pending_init (pas eu le jeton)
Action:
   - Attendre une rotation complète
   - Confirmer que pending_init contient l'IP (log debug à ajouter si besoin)

Symptôme: Ordre IP surprenant (42 avant 5)
Cause:
   - Ancienne version à tri lexicographique
Action:
   - Depuis R-24, le tri est numérique ; vérifier que le nœud tourne bien
     avec la version courante

Symptôme: Pas de réception de jeton
Causes:
   - Port `port+2` (jeton) filtré
   - Jeton perdu (crash émetteur)
Action:
   - Relancer le nœud supposé détenteur initial (IP min)
   - Vérifier logs de ré-élection: IP minimale devrait se réattribuer le jeton après timeout
   - Inspecter compteurs d'échec (actuellement internes) pour voir si toutes les IP échouent
```

## Changelog synthetique recent

- **Durcissement 2026-11-27, P0/P1 (hors protocole, v4 inchangé)** : `cdsm_cleanup()` remet `cdsm_current_instance` à `NULL` (plus d'UAF ni de fuite au second init) ; timeout de lecture et borne d'allocation sur le listener de snapshots ; ré-élection réévaluée pendant l'attente du jeton et repli si l'IP locale manque de la table ; epoch capturée sous verrou avant diffusion ; rejets de trame journalisés ; un scan vide ne purge plus la table des pairs ; validation du port et de `shm_size` ; compteur `token_fail_count` journalisé (plus de tableau mort). Tests : 9 programmes `make check`, netns 19/0.
- **Durcissement 2026-11-27, P2** : plus d'écho de broadcast (CRC de l'état distant mémorisé) ; header crypto en little-endian explicite ; nom de segment dérivé d'une empreinte du secret (le token n'apparaît plus dans `/dev/shm`) ; parsing CIDR strict ; `cdsm_peer_min_ip()` et `min_ip` copiés sous verrou ; OOM `strdup` ; logs sérialisés entre threads, rotation 10 Mio, `O_NOFOLLOW`/`FD_CLOEXEC` ; `cdsm_init` sans fuite sur échec et second init refusé ; `sample.c` verrouillé. Tests : `test_protocol` 47 assertions, netns 19/0.
- **Quick wins 2026-11-27** : tri IP **numérique** (plus lexicographique) ; header `epoch`/`orig_size` authentifié en **AAD GCM** → **protocole v5**, montée coordonnée requise ; `perror` restants remplacés par `Log` ; backoff de jeton (pairs en échec sautés, `connect()` non bloquant, `fail_count` préservé entre scans) ; compteurs d'observabilité (snapshots envoyés/reçus, trames rejetées, échecs GCM, échos évités) journalisés au cleanup ; scénarios netns S9 (client muet, R-2) et contrôle d'écho R-10 dans S6 ; harnais de fuzzing `tests/fuzz`. Tests : `test_protocol` 48 assertions, `test_peers_scan` tri/backoff, netns 25/0.
- **CI réelle 2026-12-11** : jobs `sanitizer-asan`, `sanitizer-tsan` (clang) et `install-check` en stage `test` ; scripts `ci/` (ASan, TSan, `make install` + pkg-config) ; les six rapports TSan fermés — atomiques C11 pour `cdsm_global_stop`, `stop_thread` et `listener_fd` (échange atomique du fd listener), lectures de `has_jeton` verrouillées dans les harnais. Baselines : ASan **9/0**, TSan **9/0 sans rapport**, `make check` **9/0**, netns **25/0**, boucle ASan S1+S3 **3 runs propres**. Pipelines **271–273** encore rouges sur `runner_system_failure` (démon Docker du runner `192.168.0.183:2375` non joignable), jobs de test `skipped`.
- **Pipeline 275 (2026-12-11)** : runner réparé, `build-job` et `install-check-job` **success** ; quatre jobs de test rouges, corrigés ensuite : interposition `pthread_create` dans `test_init_fail_threads` (le conteneur CI en root n'applique pas `RLIMIT_NPROC`) ; course réelle sur `first_scan_done` lue hors verrou dans `update_ips` (R-35, TSan) ; job netns réparé via `ci/netns.sh` (paquet `iproute` sous Fedora, préflight userns avec **SKIP** explicite sur runner non privilégié). Baselines après correctif : `make check` **9/0**, ASan **9/0**, TSan **9/0 sans rapport**, netns **25/0**. **Pipeline 276 (`2f09468`) : VERT, 6/6 jobs `success`** (unit/ASan/TSan 9/0, install OK) ; le job netns passe par un **SKIP** explicite car le seccomp du runner refuse les user namespaces — les 25 scénarios netns restent validés localement.
- **Protocoles v6/v7 et harnais sans privilège (2026-12-13)** : v6 (arbre de clés HKDF, handshake ECDHE-PSK X25519, snapshots chiffrés par session) et v7 (étirement Argon2id 64 MiB/t=3/p=1, sel KDF v2) ; `make check` **12/0**, ASan **12/0**, TSan **12/0**, netns **25/0**. Le job CI `netns` ne se saute plus : `ci/netns.sh` bascule en **mode loopback** quand les user namespaces sont refusés, et les 25 scénarios y passent aussi. Au passage, le pré-vol lie désormais les trois ports à l'IP locale (comme les listeners depuis D-1/8c), et un nœud n'enregistre plus de session avec lui-même.
- **F-1 / cbash (état 2026-12-15)** : décisions figées dans `DESIGN_F1.md` §11 (agent système partagé par machine/cluster, socket 0660 `/run/cbash`, groupe `cdsm`, `SO_PEERCRED` + `SO_PEERGROUPS`, socket activation systemd, LWW par clé + hook `cdsm_set_merge_fn`, sérialisation 1 Mio). L'implémentation vit dans le dépôt séparé `cdsm/cbash` (GPLv3) et **M0 à M4 sont livrés** : `libvars`, agent RPC + transport libcdsm, redémarrage agent/SIGKILL, valeurs binaires, packaging RPM x86_64 et shell **`cbash`** (bash 5.3.15 patché). Le projet ne propose que ce shell : plus de bash standard, `shared_sync`/`shared_get` supprimés ; `declare -C` propage automatiquement, le builtin est chargé automatiquement et la sync a lieu avant chaque prompt/commande de haut niveau. Tests cbash : 426 libvars, 99 RPC agent, 25 transport, 31 assertions `check-m4` ; pipelines `cbash` 326 / `libcdsm` 325 verts.
- **Relecture handshake v7 (2026-12-14)** : HS-1 — le listener handshake passe à une boucle `poll()` mono-thread (16 connexions en cours, deadline absolue à l'accept(), `CDSM_HS_READ_TIMEOUT_MS`), fermant le slowloris par réarmement de `SO_RCVTIMEO` et la saturation par une seule IP ; HS-3 — `EINTR` réessayé côté sonde `probe_ip`. Nouveau test `test_handshake_slow`. Baselines : `make check` **13/0**, ASan **13/0**, TSan **13/0 sans rapport**, netns **25/0** (netns + loopback). HS-4 (`OPENSSL_cleanse` dans HKDF/HMAC) et HS-5 (commentaires/logs Argon2id) corrigés dans `9edb6c1` ; HS-2 (rejeu de hello / rotation de sessions en attaque distribuée) est documenté comme résidu assumé dans « Limitations / Securite ».
- Scan initial synchronisé dans `cdsm_init` (réduction latence de découverte).
- Suppression de l'auto-initialisation « seul après premier scan » ; initialisation locale seulement après mutation réelle ou snapshot.
- Incrément de l'epoch désormais effectué aussi en mode solo lors de la première mutation.
- Acceptation des snapshots `epoch == local` uniquement tant que `shm_initialized == 0`.
- Réinitialisation proactive de la SHM juste après `mmap` (zéroisation) pour éviter états fantômes.
- Ajout saut dynamique des IP mortes lors du passage du jeton.
- Ajout compteurs d'échecs d'envoi de jeton par IP (reset sur succès, recréés après scan).
- Ajout ré-élection basique du jeton (timeout rotation 10s, IP minimale reprend si silence).
- Enqueue systématique des nouveaux nœuds même si SHM vide (flush snapshot vide immédiat pour débloquer cdsm_init des entrants).
- Refonte du scan réseau : pool de threads borné (`CDSM_SCAN_WORKERS`, défaut 64) au lieu d'un thread par IP, garde-fou de taille de plage (`CDSM_SCAN_MAX_HOSTS`, défaut 1024), `connect()` non bloquant avec timeout (`CDSM_CONNECT_TIMEOUT_MS`, défaut 800 ms) et parsing CIDR correct pour tout préfixe.
- `establish_connection` (`connect.c`) : `connect()` non bloquant borné par `CDSM_CONNECT_TIMEOUT_MS` + timeouts send/recv, appliqué à la diffusion et au flush. Un pair injoignable ne bloque plus l'émetteur.
- `cdsm_flush_pending_init` (`jetons.c`) : ne tient plus le mutex `inst->lock` pendant les I/O réseau. La file est drainée sous verrou, les envois se font hors verrou, et les échecs sont ré-enfilés sous verrou. La frame chiffrée est désormais construite une seule fois pour toutes les cibles.
- Sécurisation des écritures de chaînes : tous les `sprintf` vers des buffers fixes (noms SHM/sémaphore/fichiers de log dérivés du token, messages de log) remplacés par `snprintf(..., sizeof(...), ...)`; `strcpy` du programme `sample` borné. Élimine les débordements possibles avec un token long.
- Port du jeton : remplacement du `8081` en dur par `port+2` (dérivé du port de base), cohérent avec `port` (snapshots) et `port+1` (handshake). Permet plusieurs clusters sur des ports distincts sans collision.
- Pré-vol de `cdsm_init` : avant toute allocation, vérifie qu'une IP locale existe dans le CIDR et que les ports `port`/`port+1`/`port+2` sont libres sur la machine. En cas d'échec → log explicite (ex. « Port 9090 déjà utilisé… ») et `cdsm_init` retourne `NULL` au lieu d'un démarrage « fantôme » (threads qui échouaient au bind en silence, init bloquée). Best-effort (fenêtre TOCTOU minime avant le bind réel des threads).
- Validation du token dans `cdsm_init` : rejet (retour `NULL` + log) si le token est NULL/vide ou dépasse `CDSM_TOKEN_MAXLEN` (200 caractères). Évite toute troncature des noms dérivés (SHM, sémaphore, logs, verrou).
- Versionnement de la bibliothèque : nouvel en-tête public `cdsm_version.h` (`CDSM_VERSION_MAJOR/MINOR/PATCH`, `CDSM_VERSION_STRING`, `CDSM_VERSION_NUMBER`) + fonction `cdsm_version()`, démarrage à **1.0.0**. La version est loggée par `cdsm_init`. `configure.ac` renommé `scanlan` → `libcdsm` (version 1.0.0). Distinction documentée entre version bibliothèque, version protocole (`CDSM_PROTO_VERSION`) et version ABI libtool.
- **Protocole v2** : identité d'instance (`iid`, 16 o aléatoires) échangée au handshake. Un pair qui redémarre entre deux scans est détecté (il garde son IP, change d'`iid`) au lieu de rester bloqué dans `cdsm_init`. Le nœud répond aussi sur l'IP locale du cluster et non plus `INADDR_ANY` (ferme l'auto-enregistrement sur alias locaux).
- **Protocole v3** : dérivation passée à HKDF-SHA256 à deux labels. L'ancien schéma faisait `IV = cle[0..11]` — l'IV GCM était littéralement un préfixe de la clé.
- **Protocole v4** : le token n'est plus jamais le matériau de vérification. Un secret de cluster `PBKDF2-HMAC-SHA256(token, sel = CIDR normalisé + port, 600 000)` est calculé une fois au `cdsm_init` et alimente handshake, clé/IV, HMAC du jeton et noms de log. L'oracle de brute-force hors-ligne (un SHA-256 par candidat) devient un PBKDF2 par candidat. `cdsm_init` avertit (`LOG_WARN`) sur un token qui ressemble à un mot de passe humain.
- Verrou de la SHM : le sémaphore POSIX nommé est remplacé par un **mutex robust dans le segment** (`cdsm_shm_lock()` / `cdsm_shm_unlock()`). Un `kill -9` du détenteur ne gèle plus le cluster (`EOWNERDEAD` géré). `shm_sem` devient `void*` à `NULL` : les anciens `if (h->shm_sem) sem_wait(...)` deviennent des no-op **silencieux** — migration obligatoire vers `cdsm_shm_lock()`.
- Tailles SHM différentes entre nœuds : le snapshot est **rejeté avec log** (`taille SHM incompatible`) au lieu d'être appliqué par troncature silencieuse. Le `ftruncate` n'est plus conditionné qu'à un vrai changement de taille, et le champ `data_size` de l'en-tête de segment est enfin vérifié.
- Durcissement : `pthread_create`/`malloc`/`strdup` vérifiés avec nettoyage, `localtime()` → `localtime_r()`, `MSG_NOSIGNAL` sur tous les send, permissions 0600 (`umask(0)` retiré), token absent des noms de fichiers de log, timeout de lecture sur les listeners (une connexion silencieuse ne gèle plus la circulation du jeton), `cdsm_init` refuse un CIDR NULL/vide/invalide.
- Industrialisation : drapeaux de durcissement à la compilation, fichier `libcdsm.pc` (pkg-config), tests unitaires branchés dans `make check`, intégration nette (netns) sous `tests/netns`, CI, `make install` des en-têtes dans `$(includedir)/cdsm/` et des bibliothèques statique + dynamique.


## Modele de securite

Composants actuels:

- Secret de cluster : `Argon2id(token, sel=CIDR normalise+port, 64 MiB, 3, 1)`,
  32 octets, calcule une fois au `cdsm_init`. **Le token brut n'est le matériau de
  vérification d'aucun canal.**
- Chiffrement: AES-256-GCM. Cle et IV derives du nonce de transfert par
  **HKDF-SHA256 à deux labels** (IKM = cle de session du destinataire) —
  matériaux indépendants. Nonce 16 octets aleatoire par transfert, inline.
  Compression zlib une fois, chiffrement par destinataire.
- Integrite + authenticite: tag GCM (16 octets) + AAD `epoch|orig_size` du
  header (v5) + verification du jeton via `HMAC-SHA256(K_token, nonce)`
  tronque a 16 octets
- Filtrage cluster: handshake v6/v7 ECDHE-PSK sur `port+1` (X25519 ephemere,
  tags HMAC sur le transcript, verification du tag client avant reponse)
- Isolation logique: noms SHM derives d'une empreinte du **secret** et du port
  (`/cdsm_shm_<empreinte>_<port>`) ; noms de fichiers de log derives du meme
  type d'empreinte (le token n'apparaît ni dans `/dev/shm` ni dans les logs)
- Protection de la SHM : mutex **robust** `PTHREAD_PROCESS_SHARED` pose dans le
  segment (plus de sémaphore POSIX nommé) ; `cdsm_shm_lock()`/`cdsm_shm_unlock()`
  sont l'unique voie supportée

Forces:

- Mise en place legere, faible overhead (l'étirement ne coûte qu'au démarrage)
- Token jamais envoye en clair, jamais verifie directement
- Un échantillon capturé ne se teste plus qu'au prix d'un Argon2id par candidat
- Zeroisation SHM au demarrage (evite etat fantome) ; desaccord de taille SHM
  entre nœuds = rejet journalisé, plus de troncature silencieuse
- Verrou robust : un `kill -9` du détenteur ne gèle plus le cluster

Limites:

- Authentification = PSK partagee : pas d'identite par nœud, pas de revocation
  individuelle ; un porteur du token peut s'authentifier (trafic futur)
- Forward secrecy des snapshots en place (X25519 ephemere) ; pas de ratchet
  entre sessions successives
- Le handshake est un ECDHE-PSK maison (1 aller-retour), pas Noise/TLS : a faire
  relire avant deploiement public
- Trois sous-cles HKDF (handshake, jeton, noms) depuis v6 ; Argon2id depuis v7
- Pas de protection anti-rejeu dediee
- Token faible => brute force seulement **ralenti**, pas rendu impossible
- `HMAC` du jeton tronque a 16 octets (suffisant pour authentifier, non pour une
  intégrité forte)

Recommandations:

- Token aleatoire : `openssl rand -hex 32`
- CIDR minimal
- Surveiller logs CRC / decrypt / « taille SHM incompatible » / protocole incompatible
- Rotation du token : prévoir un redémarrage **coordonné** de tous les nœuds
  (le secret en dérive ; un nœud qui garde l'ancien réglage est rejeté)

Roadmap securite (voir section Roadmap) : KDF à mémoire dure (Argon2id), TLS
mutuel, ratchet de clé, limite de débit au handshake.

## API Reference

### cdsm_init

```c
cdsm_shm_info_t* cdsm_init(const char *token, const char *cidr, int port, size_t shm_size);
```

Demarre l'infrastructure (threads, scan initial) et retourne une instance ou NULL.

**Un seul `cdsm_init` actif par processus** : un second appel sans `cdsm_cleanup`
préalable retourne `NULL` (R-18), pour ne pas remplacer les globales lues par
les threads de l'instance en cours ni réinitialiser le rwlock.

Retourne `NULL` (sans rien démarrer) si :

- `token` est NULL/vide ou dépasse `CDSM_TOKEN_MAXLEN` (200 caractères) ;
- `cidr` est NULL/vide, ou n'est pas un CIDR IPv4 valide (`a.b.c.d/0-32`) — le
  sel du KDF en dépend, un CIDR invalide est refusé à l'initialisation ;
- `port` est hors de **[1, 65533]** (`port+1` et `port+2` doivent tenir dans
  `[1, 65535]`) ;
- `shm_size` vaut 0 ou dépasse `CDSM_MAX_PLAIN_SIZE` (256 Mio) ;
- aucune IP locale ne correspond au `cidr` ;
- un des ports `port` / `port+1` / `port+2` est déjà utilisé sur la machine.

Dans tous ces cas, un message explicite est écrit dans le fichier de log `.err`
(les refus antérieurs à l'étirement du secret atterrissent dans
`libcdsmlog_unknown.log`, les autres dans `libcdsmlog_<hash-du-secret>.log`).

Coût : `cdsm_init` étire le token en un secret de cluster (Argon2id, 64 MiB,
3 passes), soit **~0,3 s au démarrage**. Un `LOG_WARN` est émis si le token
ressemble à un mot de passe humain.

### cdsm_cleanup
```c
void cdsm_cleanup(cdsm_shm_info_t* inst);
```

Arret ordonne: stop flags, join threads, fermeture/ unlink ressources.
Journalise une ligne INFO avec les compteurs d'observabilité (snapshots
envoyés/reçus, trames rejetées, échecs GCM, échos évités) avant de libérer.

### cdsm_version
```c
const char* cdsm_version(void);
```

Retourne la version de la bibliothèque sous forme `"MAJOR.MINOR.PATCH"` (ex. `"1.0.0"`). Des macros équivalentes sont disponibles à la compilation dans `cdsm_version.h` : `CDSM_VERSION_MAJOR/MINOR/PATCH`, `CDSM_VERSION_STRING`, et `CDSM_VERSION_NUMBER` (entier comparable `MAJOR*10000 + MINOR*100 + PATCH`). `cdsm_init` loggue la version au démarrage.

### Champs clefs (cdsm_shm_info_t)

- shm_ptr / shm_size: segment partage (donnees seules ; l'en-tete interne pose par
  la bibliotheque en tete de segment n'est jamais visible de l'application)
- shm_sem: **@deprecated, vaut toujours `NULL`** (v2). Le verrou n'est plus un
  semaphore POSIX nomme mais un **mutex robust dans le segment**. Un appelant qui
  fait `if (h->shm_sem) sem_wait(...)` croit verrouiller alors qu'il ne verrouille
  **rien du tout** : passer par `cdsm_shm_lock(inst)` / `cdsm_shm_unlock(inst)`.
- shm_mtx: pointeur vers le mutex robust du segment (interne, ne pas y toucher)
- shm_epoch: version logique
- shm_initialized: etat init
- first_scan_done: scan initial fait
- pending_init / pending_init_count: file des IPs a initialiser
- listener_fd: socket snapshots
- token_listener_fd: socket jeton (port+2)
- handshake_listener_fd: socket handshake (port+1)

### Threads

- update_dsm: detecte modifications locales
- update_shm: recoit snapshots
- update_ips: scan / detection pairs
- token_listener_thread: circulation jeton
- cdsm_handshake_listener_thread: filtrage token

## Versionnement de la bibliotheque

Trois versionnements indépendants coexistent ; ne pas les confondre.

| Versionnement | Où | Valeur actuelle | Rôle |
|---------------|-----|-----------------|------|
| Version bibliothèque | `include/cdsm_version.h` (`CDSM_VERSION_*`) + `configure.ac` (`AC_INIT`) | **1.0.2** | Version « produit » de libcdsm, exposée par `cdsm_version()` et loggée au démarrage. |
| Version protocole réseau | `include/cdsm_proto.h` (`CDSM_PROTO_VERSION`) | **9** | Transportée dans le header de frame **et en tête du handshake**, vérifiée à la réception (rejet si incompatible). Historique : v2 = iid au handshake, v3 = HKDF clé/IV, v4 = secret étiré, v5 = header crypto authentifié en AAD GCM, v6 = arbre de clés + handshake X25519 + snapshots par session, v7 = Argon2id + sel v2, v8 = payload interne plein/delta (`include/cdsm_delta.h`), v9 = fragmentation au-delà de 64 Kio. |
| Version ABI (libtool) | `src/Makefile.am` (`-version-info current:revision:age`) | **1:0:0** → `libcdsm.so.1` | Compatibilité binaire du `.so`. |

Politique de bump suggérée :

- **Version bibliothèque** : SemVer. Incrémenter `cdsm_version.h` **et** `configure.ac` ensemble (mêmes chiffres).
  - PATCH : corrections sans changement d'API ni de protocole.
  - MINOR : ajouts rétro-compatibles (nouvelle fonction, nouvelle option).
  - MAJOR : rupture d'API ou de comportement.
- **Version protocole** : incrémenter `CDSM_PROTO_VERSION` **dès que le format de frame change** (header, ordre des champs, algos). Deux nœuds de versions de protocole différentes se rejettent mutuellement — prévoir une montée de version coordonnée sur tout le cluster.
- **Version ABI libtool** : suivre les règles libtool (`current`/`revision`/`age`) lors d'un changement de l'interface binaire de la `.so`, indépendamment de la version produit.

> Note : `shm_epoch` n'est PAS une version de code — c'est un compteur logique runtime de l'état de la SHM.

## Projet bash a variables cluster (F-1)

Cap fixé le 2026-10-06 : intégrer libcdsm dans un **shell bash patché** pour
proposer des **variables partagées entre machines** sur un même réseau. La
bibliothèque fournit le transport (SHM + réseau + élection de jeton) ; le shell
ajoute la couche variables.

**État au 2026-12-15 : F-1 livré jusqu'à M4 dans le dépôt séparé `cdsm/cbash`
(GPLv3).** Décisions figées dans `DESIGN_F1.md` §11 :

- **Agent système** `cdsm-agent` par couple (machine, cluster) : socket
  `/run/cbash/<cluster>.sock` (0660 `root:cdsm`), groupe autorisé `cdsm`,
  `SO_PEERCRED` + `SO_PEERGROUPS`, socket activation systemd ; plusieurs uid
  partagent le même cluster.
- **Table LWW par clé** `(Lamport, origine)`, hook `cdsm_set_merge_fn` dans
  `libcdsm`, sérialisation complète avec budget 1 Mio.
- **Shell `cbash` uniquement** (bash 5.3.15 + patchs GNU 001..015 + patch
  `cbash-cluster.patch`) : attribut **`declare -C`**, hooks SET/UNSET, builtin
  `sharedvars.so` **chargé automatiquement** au démarrage (`$CBASH_BUILTIN`,
  puis `/usr/local/lib`, `/usr/lib64`, `/usr/lib`), synchronisation
  automatique avant chaque prompt et chaque commande de haut niveau
  (script/stdin/`-c`), tombes distantes retirant les copies locales.
  `shared_sync` et `shared_get` **n'existent pas** dans cbash ; le chargement
  du builtin dans un bash standard n'est plus fourni ni supporté.
- Commandes d'administration restantes : `shared_export`, `shared_unset`,
  `shared_status`, `shared_list`, `shared_reset --yes` (reset LWW, format
  filaire v3) ; GC automatique TTL des tombes ; `SUBSCRIBE`/`NOTIFY` ; `declare -Cx` combine cluster et export.
- **Packaging** : deux RPM x86_64 au nom générique (sans `.fcXX`) —
  `libcdsm-1.0.2-1.x86_64.rpm` et `cbash-1.0.2-1.x86_64.rpm` — produits en CI
  et conservés en artifacts (`expire_in: never`, Generic Packages sur tag).
  Le contenu binaire reste lié à l'ABI de l'image de build (glibc/OpenSSL).

Voir [`../cbash/docs/INSTALL.md`](../cbash/docs/INSTALL.md) et
`../cbash/docs/M4_PLAN.md` pour l'installation et la sémantique cbash.
`DESIGN_F1.md` conserve la conception initiale et ses options historiques ;
les choix retenus sont ceux ci-dessus. Limites v1 : `SUBSCRIBE`/`NOTIFY`
persistant (chaque shell ne refait un `LIST` que sur notification de révision,
repli pull complet à la reconnexion) et GC automatique TTL des tombes
(`CBASH_TOMBSTONE_TTL_S`, défaut 7 jours) sont **livrés dans cbash 1.0.1** ;
la synchronisation reste appliquée aux frontières de commande (prompt /
commande de haut niveau). Limite restante : un nœud hors ligne plus longtemps
que le TTL des tombes perd les modifications non relayées.

## Roadmap

Technique:

- AES-256-GCM (authenticite + integrite) — **fait**
- IV aleatoire par frame + stockage dans header — **fait**
- Dérivation clé/IV indépendante (HKDF deux labels) — **fait** (v3)
- Étirement du token (PBKDF2 en v4, **Argon2id depuis v7**) — **fait**
- Header crypto authentifié en AAD GCM (epoch/orig_size) — **fait** (v5)
- Arbre de clés (séparation de domaine), handshake ECDHE-PSK X25519 et
  snapshots chiffrés par session — **fait** (v6)
- Limite de débit du handshake — **fait**
- KDF à mémoire dure (Argon2id) et/ou TLS mutuel (identité par nœud).
- Diffs incrementaux (delta sync) — **fait** (v8 : payload interne plein/delta,
  base_epoch + base_crc32, repli plein si plus petit ou après échec/8 deltas)
- Fragmentation des snapshots/deltas au-delà de 64 Kio — **fait** (v9 :
  payload interne de type 2, réassemblage par pair avec TTL)
- Tri IP numerique — **fait**
- Compression adaptative / seuil
- Anti-rejeu (fenetre epochs) (PARTIEL: la monotonie de l'epoch couvre les cas simples; pas encore de fenetre d'epochs dediee)
- Re-election jeton (timeouts) (PARTIEL: ré-attribution basique déjà implémentée, raffiner stratégie quorum / backoff)
- Compteurs d'observabilité (snapshots envoyés/reçus, rejets, échecs GCM, échos) — **fait** (journalisés au cleanup)
- Multi-cluster par processus : supprimer l'état global (`token`, `cidr`, `port`, `cdsm_peers`, `cdsm_peer_count`, `cdsm_secret`, `cdsm_local_iid`, `has_jeton`, `cdsm_current_instance`) au profit d'un contexte porté par `cdsm_shm_info_t`, afin qu'un même processus puisse rejoindre plusieurs clusters. LIMITATION ASSUMÉE actuellement : un seul cluster par processus. Ce n'est pas un nettoyage d'API de plus : c'est la condition d'existence du gap n°1 du [projet bash à variables cluster (F-1)](#projet-bash-a-variables-cluster-f-1), où un même hôte devra faire cohabiter plusieurs shells sur le même cluster.

Observabilite:

- Compteurs snapshots envoyés/reçus, trames rejetées, échecs GCM, échos évités — **fait** (log INFO au cleanup).
- Mode debug hexdump (à faire).

Resilience:

- Retry progressif backoff reseau (PARTIEL: ré-enfilement des IP en échec dans `pending_init` + compteurs d'échec de passage du jeton; pas encore de backoff progressif ni de purge des IP durablement injoignables)
- Rattrapage en streaming si grande SHM

## Securite

Resume rapide — details dans "Modele de securite".

- Secret de cluster : `Argon2id(token, sel=CIDR+port, 64 MiB, 3, 1)`, calculé
  une fois au `cdsm_init`. Le token brut n'est le matériau de vérification d'aucun
  canal. Protocole **v9** : arbre de clés (K_hs/K_token/K_name), handshake
  ECDHE-PSK X25519, snapshots chiffrés par session, payload interne plein ou
  delta (`cdsm_delta.h`), fragmentation des gros payloads (v9), authentifié
  par le même GCM.
- Chiffrement: AES-256-GCM, clé et IV dérivés par HKDF-SHA256 à deux labels
  depuis la clé de session (nonce aleatoire par transfert, inline) + AAD
  `epoch|orig_size` (v5) + compression zlib unique
- Handshake: X25519 éphémère + tags HMAC sur le transcript ; un client sans PSK
  n'obtient aucune réponse
- Jeton authentifie: `HMAC-SHA256(K_token, nonce)` tronque a 16 octets
- Limitations: authentification par PSK partagée (pas d'identité par nœud),
  handshake maison non formellement vérifié, HMAC du jeton tronqué à 16 octets
  (suffisant pour authentifier)

## Contribuer

Les contributions sont les bienvenues ! Merci de documenter vos modifications et d’ajouter des tests.

## Auteur

- cloud4t0r (<superbezo@gmail.com>)

## Licence

**MIT** — voir le fichier [LICENSE](LICENSE).

## Statut

Projet en développement actif.
