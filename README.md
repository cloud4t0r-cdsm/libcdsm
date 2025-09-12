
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
