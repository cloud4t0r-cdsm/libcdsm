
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
	- Le flush (envoi de la SHM aux IP en attente) se produit uniquement quand le nœud détient le jeton et que la SHM n'est pas entièrement vide.
	- Si le nœud a déjà le jeton au moment où une IP est découverte, on tente un flush immédiat (si la SHM contient au moins un octet non nul), sinon ce sera différé.
4. Snapshot sécurisé
	- La SHM est copiée sous sémaphore, puis envoyée en TCP aux nouveaux nœuds.
	- Chaque diffusion réussie retire l'IP de la file; en cas d'échec, l'IP reste pour une tentative future.
5. Circulation continue du jeton
	- Même en absence de changements locaux, le jeton circule régulièrement pour permettre à d'autres nœuds de flusher leur file.

### Pourquoi différer l'envoi ?
Propager une SHM initialisée à zéro n'apporte rien et gaspille de la bande passante. Le mécanisme attend donc qu'au moins un octet change avant de pousser l'état initial.

### Conditions d'envoi initial
Un envoi ciblé vers UN nouveau nœud (direction existant -> entrant) est déclenché si :
- Le nœud existant détient le jeton (`has_jeton == true`) ET SHM non vide, OU
- Le nœud existant est l'IP minimale ET SHM non vide (accélération facultative).

Le nœud entrant n'essaie jamais d'initialiser les autres : il est en mode « pull passif » et attend qu'un nœud stable le pousse.

### Résumé visuel
```
Découverte IP -> (nouvelle?) -> ajout à pending_init
								| (jeton détenu & SHM non vide)
								+----------> flush immédiat
								| (sinon)
								v
			 Attente rotation du jeton -> flush différé
```

### Robustesse et extensions possibles
- Retenter N fois puis purger les IP injoignables.
- Ajouter un hash/CRC envoyé séparément pour validation côté récepteur.
- Compresser conditionnellement seulement au-delà d'un seuil.
- Thread dédié pour le flush afin de désengorger la boucle DSM si latence réseau élevée.
- Versionnement (implémenté) : chaque diffusion inclut un numéro d'epoch croissant, permettant d'ignorer une initialisation tardive ou obsolète.

## Versionnement / Epoch de la SHM
Un champ `shm_epoch` (64 bits) suit l'évolution logique de la mémoire partagée.

Principes :
- Initialisé à 1 lors de `cdsm_init`.
- Incrémenté juste avant chaque diffusion due à une modification détectée (CRC différent).
- Les envois (broadcast ou init ciblée) encapsulent `epoch || payload`.
- À la réception :
	- Si `incoming_epoch > shm_epoch_local` → acceptation, mise à jour complète, mise à jour locale de `shm_epoch`.
	- Sinon → ignoré silencieusement (protection contre un envoi retardé).

Avantages :
- Évite la régression de l'état quand un flush d'initialisation arrive après des mises à jour plus récentes.
- Compatible avec futures optimisations (diffs incrémentaux, compression sélective).

Limites actuelles :
- Pas de gestion de rollback ni de saut d'epoch (simple monotonie).
- Aucune vérification d'intégrité séparée (seul le protocole d'encapsulation assure la cohérence sur la taille).

## Gestion du jeton
- Élection initiale : l'IP lexicographiquement minimale obtient le jeton si plusieurs pairs sont présents.
- Rotation : envoi point-à-point sur port 8081 TCP.
- Utilisation : protège la diffusion et ordonne l'accès à certaines opérations globales (comme le flush initial des nouveaux nœuds).

## Bonnes pratiques d'intégration
- Toujours vérifier que la taille allouée correspond à la structure partagée réelle.
- Limiter les écritures fréquentes (pour éviter diffusion inutile si vous ajoutez plus tard une propagation sur changement).
- Instrumenter avec des logs conditionnels pour diagnostiquer les délais d'initialisation.

## Exemple simplifié de cycle
```
// Après cdsm_init()
thread update_ips -> découvre 192.168.0.42 -> enqueue -> attend jeton
thread update_dsm -> détient jeton -> voit pending_init non vide & SHM non vide -> flush -> retire 192.168.0.42
```

## FAQ (extraits)
Q: Pourquoi mon nouveau nœud ne reçoit rien immédiatement ?
R: Soit la SHM est encore vide, soit le nœud qui vous a détecté n'avait pas le jeton au moment de la découverte. L'envoi interviendra lors d'un prochain passage du jeton.

Q: Et si la SHM ne change jamais ?
R: Aucun flush n'est fait (conçu ainsi). Vous pouvez forcer une initialisation en écrivant un octet marqueur dans la SHM juste après `cdsm_init`.

Q: Peut-on forcer un flush manuel ?
R: Une fonction utilitaire pourrait être ajoutée (ex: `cdsm_force_flush_pending()`), non implémentée actuellement.


## Sécurité
- Les échanges sont compressés et chiffrés (AES-256)
- Pensez à sécuriser la gestion des clés et à authentifier les nœuds

## Contribuer
Les contributions sont les bienvenues ! Merci de documenter vos modifications et d’ajouter des tests.

## Auteur
- Superbezo (superbezo@gmail.com)

## Licence
Voir le fichier LICENSE (à compléter).

## Statut
Projet en développement actif.
