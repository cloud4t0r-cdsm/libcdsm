
# libcdsm

Bibliothèque C pour la synchronisation et le partage de mémoire distribuée sur un cluster local.

## Description

libcdsm permet de synchroniser des données entre plusieurs nœuds d’un cluster via la mémoire partagée POSIX, des sémaphores, des threads et des communications réseau TCP. Elle intègre la découverte automatique des membres du cluster, la gestion d’un jeton de coordination, la compression/chiffrement des données échangées, et un système de logs avancé.

## Fonctionnalités principales

- Découverte automatique des nœuds du cluster (scan réseau CIDR)
- Synchronisation de la mémoire partagée entre nœuds
- Compression (zlib) et chiffrement (AES-256, OpenSSL) des données
- Système de jeton pour la coordination des accès
- Logs multi-niveaux (info, warning, error, stdout, stderr)

## Installation

### Prérequis

- Linux (POSIX)
- Bibliothèques : OpenSSL, zlib, pthread
- Outils : autotools, gcc

### Compilation

```sh
./autoregenere.sh
cd build
make
```

## Utilisation

Exemple d’utilisation :

```sh
./sample <cidr> <port>
```

Dans votre code :

```c
#include "libcdsm.h"
cdsm_shm_info_t* shm_info = cdsm_init(token, cidr, port, sizeof(int));
// Utilisez shm_info->shm_ptr pour accéder à la mémoire partagée
cdsm_cleanup(shm_info);
```

## Architecture

- `src/` : code source principal
- `include/` : headers publics
- `build/` : fichiers générés

## Flux d'initialisation des nouveaux nœuds

Lorsqu'un nouveau nœud rejoint le cluster, il doit recevoir l'état courant de la mémoire partagée (SHM) pour être cohérent. Ce processus est volontairement découplé de la découverte réseau afin d'éviter des envois précipités ou redondants.

### Étapes

1. Scan réseau périodique (`update_ips`)
   - Découvre les nœuds accessibles via le CIDR fourni.
   - Construit une liste triée d'IP (`open_ips`) pour l'anneau logique du jeton.
   - Sur un nœud déjà présent : il détecte les nouvelles IP et les ajoute à la file d'attente d'initialisation (`pending_init`).
   - Sur un nœud qui démarre et voit déjà plusieurs pairs : il NE met personne en file (il attend d'être initialisé par eux).
2. File d'attente (`pending_init`)
   - Stocke les IP des nœuds à synchroniser.
   - Pas de duplication (filtrage interne).
   - Pas d'ajout de l'IP locale.
3. Déclenchement d'un flush
   - Le flush (envoi de la SHM ou d'un snapshot vide) se produit quand le nœud détient le jeton.
   - NOUVEAU : tant qu'aucune mutation « significative » n'a eu lieu (SHM entièrement zéro), un snapshot INITIAL VIDE est quand même envoyé à chaque nouveau nœud découvert (un par IP) afin qu'il ne reste pas bloqué.
   - Dès qu'au moins un octet change, les prochains flush contiennent la SHM réelle.
4. Snapshot sécurisé
   - La SHM est copiée sous sémaphore, puis envoyée en TCP aux nouveaux nœuds.
   - Chaque diffusion réussie retire l'IP de la file; en cas d'échec, l'IP reste pour une tentative future.
5. Circulation continue du jeton
   - Même en absence de changements locaux, le jeton circule régulièrement pour permettre à d'autres nœuds de flusher leur file.

### Pourquoi envoyer désormais un snapshot vide ?

Pour éviter qu'un nœud secondaire reste indéfiniment bloqué dans `cdsm_init` tant que le producteur principal n'a pas encore écrit. Le coût réseau d'un snapshot vide compressé/chiffré est négligeable.

### Conditions d'envoi initial

Cas SHM vide :

- Chaque nouveau nœud découvert est enfilé et recevra un snapshot vide lors d'un passage du jeton.

Cas SHM non vide :

- Envoi normal du contenu (compressé + chiffré) quand le jeton est détenu.

Le nœud entrant n'essaie jamais d'initialiser les autres : il attend passivement.

### Résumé visuel (mis à jour)

```text
Découverte IP -> (nouvelle?) -> ajout à pending_init
                        | (jeton détenu)
                        +----------> flush (snapshot vide si SHM toute zéro, sinon contenu)
                        | (sinon)
                        v
             Attente rotation du jeton -> flush différé
```

### Robustesse et extensions possibles

- Retenter N fois puis purger les IP injoignables.
- Passer CRC32 + AES-CBC à AES-GCM (authentification intégrée) — actuellement : CRC32 sur bloc compressé+chiffré.
- Compresser conditionnellement seulement au-delà d'un seuil.
- Thread dédié pour le flush afin de désengorger la boucle DSM si latence réseau élevée.
- Versionnement (implémenté) : chaque diffusion inclut un numéro d'epoch croissant, permettant d'ignorer une initialisation tardive ou obsolète.
- Option future : header "magic|version" pour compat ascendante.

## Versionnement / Epoch de la SHM (et initialisation bloquante)

Un champ `shm_epoch` (64 bits) suit l'évolution logique de la mémoire partagée.

Principes :

- Initialisé à 1 lors de `cdsm_init`.
- Incrémenté juste avant chaque diffusion due à une modification détectée (CRC différent) par le producteur du changement.
- Header enrichi : `epoch | orig_size | cipher_size | crc32 | data_compress+chiffre`.
- À la réception :
  - Si `incoming_epoch > local` → acceptation.
  - Si `incoming_epoch == local` ET la SHM locale n'est pas encore initialisée (`shm_initialized == 0`) → acceptation d'un snapshot (même epoch) pour lever le blocage.
  - Sinon → ignoré.

### Avantages

- Évite la régression de l'état quand un flush d'initialisation arrive après des mises à jour plus récentes.
- Compatible avec futures optimisations (diffs incrémentaux, compression sélective).

### Limites actuelles


- Pas de gestion de rollback ni de saut d'epoch explicite.
- Intégrité : CRC32 (non cryptographiquement forte) + AES-CBC (pas d'authentification) — améliorable via AES-GCM.
- Pas d’anti-rejeu dédié (l’epoch monotonique couvre les cas simples).

Blocage dans `cdsm_init` :

- Les nœuds non minimaux attendent soit un snapshot (même vide) soit de devenir seuls, soit d'être l'IP minimale.
- L'IP minimale peut sortir immédiatement et servira de source initiale.

### Réinitialisation proactive de la SHM (NOUVEAU)

Au tout début de `cdsm_init` (immédiatement après le `mmap` du segment POSIX), la zone
est désormais remise à zéro via `memset(...,0)`. Objectif :

- Éviter de relire des valeurs résiduelles laissées par un processus précédent mort
   brutalement (kill -9, crash) sans passage par `cdsm_cleanup`.
- Garantir qu'un nœud redémarré démarre d'un état propre et appliquera ensuite le
   snapshot reçu (si d'autres nœuds existent) ou deviendra la source initiale s'il est
   seul ou IP minimale.

Impact :

- Un nœud redémarré ne « ressuscite » pas des données obsolètes localement.
- Si plusieurs nœuds redémarrent simultanément alors qu'aucun n'avait persisté un état
   ailleurs, l'état partagé repart légitimement de zéro.

Edge cases / Limitations :

- Pas de mode "préserver contenu local" actuel (option future : variable d'environnement
   `CDSM_PRESERVE_SHM=1`).
- Si une optimisation future de "diffs" est ajoutée, s'assurer qu'un snapshot complet
   est bien rejoué après un reset.

Bonne pratique : toute application qui s'attend à retrouver un état précédent devrait
gérer une persistance externe (fichier, base) puis réinitialiser/modifier la SHM après
restauration applicative.

## Gestion du jeton

- Élection initiale : l'IP minimale (ordre lexicographique actuel) obtient le jeton si plusieurs pairs sont présents.
- Rotation : envoi point-à-point sur port 8081 TCP.
- Utilisation : sérialise les flushs et diffusions.
- Amélioration potentielle : comparer les IP en format numérique pour un ordre plus intuitif.

## Bonnes pratiques d'intégration

- Toujours vérifier que la taille allouée correspond à la structure partagée réelle.
- Limiter les écritures fréquentes (pour éviter diffusion inutile si vous ajoutez plus tard une propagation sur changement).
- Instrumenter avec des logs conditionnels pour diagnostiquer les délais d'initialisation.

## Exemple simplifié de cycle

```text
// Après cdsm_init()
thread update_ips -> découvre 192.168.0.42 -> enqueue -> attend jeton
thread update_dsm -> détient jeton -> voit pending_init non vide & SHM non vide -> flush -> retire 192.168.0.42
```

## FAQ (extraits)

Q: Pourquoi mon nouveau nœud ne reçoit rien immédiatement ?
R: Soit la SHM est encore vide, soit le nœud qui vous a détecté n'avait pas le jeton au moment de la découverte. L'envoi interviendra lors d'un prochain passage du jeton.

Q: Et si la SHM ne change jamais ?
R: Chaque nouveau nœud recevra quand même un snapshot vide (non bloquant). Une écriture réelle déclenchera les incréments d'epoch.

Q: Peut-on forcer un flush manuel ?
R: Une fonction utilitaire pourrait être ajoutée (ex: `cdsm_force_flush_pending()`), non implémentée actuellement.

Q: Pourquoi accepter un epoch égal ?
R: Uniquement pour lever le blocage initial d'un nœud encore non initialisé (`shm_initialized == 0`). Ensuite les epochs égales sont ignorées.


## Sécurité

- Les échanges sont compressés et chiffrés (AES-256)
- Pensez à sécuriser la gestion des clés et à authentifier les nœuds

## Contribuer

Les contributions sont les bienvenues ! Merci de documenter vos modifications et d’ajouter des tests.

## Auteur

- Superbezo (<superbezo@gmail.com>)

## Licence

Voir le fichier LICENSE (à compléter).

## Statut

Projet en développement actif.
