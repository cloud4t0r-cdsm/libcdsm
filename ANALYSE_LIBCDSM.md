# Analyse du projet `libcdsm`

Date: 2025-09-17

## 1. Objectif du projet
`libcdsm` est une bibliothèque C visant à offrir une forme rudimentaire de mémoire partagée distribuée (DSM) sur un cluster local. Elle combine:
- découverte des nœuds via scan réseau (CIDR + port),
- synchronisation de blocs de mémoire via sockets TCP,
- coordination avec un “jeton” (token passing),
- compression (zlib) + chiffrement (annoncé AES-256/OpenSSL),
- journalisation multi-niveaux,
- gestion d’une zone de mémoire partagée POSIX avec threads de mise à jour.

## 2. API publique actuelle
Headers exposés:  
- `libcdsm.h`: fonctions publiques:
  - `cdsm_shm_info_t* cdsm_init(const char *token,const char *cidr,int port,size_t size);`
  - `void cdsm_cleanup(cdsm_shm_info_t*);`
  - `const char* cdsm_version(void);` (via `cdsm_version.h`)
- `cdsm_version.h`: version de la bibliothèque (`CDSM_VERSION_MAJOR/MINOR/PATCH`, `CDSM_VERSION_STRING`, `CDSM_VERSION_NUMBER`), démarrage à 1.0.0. À distinguer de `CDSM_PROTO_VERSION` (protocole réseau) et de la version ABI libtool (`-version-info`).
- Structures dans `cdsm_shm.h`: `cdsm_shm_info_t` (pointeur SHM, taille, sémaphore, 3 threads, mutex, flag stop).
- `cdsm_common.h` exporte (via `extern`) plusieurs variables globales (token, cidr, port, count, open_ips, has_jeton). Cela réduit l’encapsulation.

Manquent dans l’API publique:
- Aucune fonction pour écrire/lire de façon thread-safe (l’utilisateur manipule directement `shm_ptr`).
- Aucune fonction pour forcer une diffusion ou récupérer la liste des nœuds.
- Aucune gestion de clé/IV pour chiffrement dans l’API.

## 3. Architecture et composants

| Composant | Rôle | Observations |
|-----------|------|--------------|
| `scanlan.c` | Scan du réseau (plage CIDR) via handshake, découverte des pairs. Thread `update_ips`. | REFONDU: pool de threads borné (`CDSM_SCAN_WORKERS`, défaut 64), garde-fou de plage (`CDSM_SCAN_MAX_HOSTS`, défaut 1024), `connect()` non bloquant avec timeout (`CDSM_CONNECT_TIMEOUT_MS`, défaut 800 ms), parsing CIDR correct pour tout préfixe. Plus de thread-par-IP ni de risque sur /16. |
| `refresh_shm.c` | Serveur TCP qui reçoit un bloc mémoire complet et le copie dans la SHM locale. Thread `update_shm`. | Attend exactement `shm_size` octets; pas de protocole (pas d'entête, pas de version, pas de taille dynamique, pas d’intégrité). |
| `refresh_dsm.c` | Détecte changements et diffuse la SHM compressée+chiffrée aux pairs après obtention du jeton. | **ACTIF** (thread `update_dsm` lancé à `libcdsm.c:242`). Contient aussi la gestion dynamique des nœuds (purge des IP injoignables) — voir rapport d’audit, 6 bugs identifiés. |
| `jetons.c` | Attente / transfert d’un jeton via `port+2` (dérivé du port de base). | Pas d’algorithme complet de cycle (anneau) ni de choix de destinataire fiable; essaie séquentiellement les IP découvertes. |
| `connect.c` | Connexion TCP avec `connect()` non bloquant + timeout configurable (`CDSM_CONNECT_TIMEOUT_MS`, défaut 800 ms) et timeouts send/recv. | Un hôte injoignable ne bloque plus l'appelant; pas encore de retry automatique au-delà de la file `pending_init`. |
| `compress_mem.c` & `uncompress_mem.c` | Fonctions de compression + chiffrement AES-256-CBC et l’inverse. | **Intégrées à la voie réseau** : utilisées par `cdsm_flush_pending_init` (jetons.c), `broadcast_shm_to_cluster` (refresh_dsm.c) et `update_shm` (refresh_shm.c). Clé/IV dérivées de façon déterministe du token. |
| `logs.c` | Journalisation basique multi-flux avec verrou fichier. | Pas de rotation, pas de niveau dynamique, noms de fichiers dépendant du token. |
| `libcdsm.c` | Initialisation SHM, sémaphore, threads `update_shm` + `update_ips` + `update_dsm`. | Mutex **bien initialisé** (`libcdsm.c:219`). 5 threads: `update_shm`, `update_ips`, `update_dsm`, `token_listener_thread`, `handshake_listener_thread`. |
| `cdsm_node.c` / `cdsm_view.c` | Programme client (écriture/lecture) et visualiseur read-only. | Utilisent la SHM synchronisée avec verrou local (`cdsm_test_lock`/`cdsm_test_unlock` via sémaphore POSIX). |

## 4. Flux d’exécution actuel (réel)
1. `cdsm_init()` crée SHM + sémaphore + initialise le mutex (`libcdsm.c:219`).
2. Lance **cinq** threads:
   - `update_shm` (refresh_shm.c): écoute sur `port`, reçoit un bloc compressé+chiffré, le déchiffre/décompresse et copie dans la SHM (`cdsm_recv_block` → `cdsm_decrypt_uncompress`).
   - `update_ips` (scanlan.c): scan périodique (10 s) et mise à jour `open_ips` sous WRLOCK.
   - `update_dsm` (refresh_dsm.c): détecte les changements locaux et diffuse la SHM compressée+chiffrée aux pairs après obtention du jeton.
   - `token_listener_thread` (jetons.c): écoute sur `port+2` et gère la réception du jeton.
   - `handshake_listener_thread` (handshake.c): écoute sur `port+1` et valide les nonces SHA-256.
3. **Émission active**: `broadcast_shm_to_cluster` (refresh_dsm.c) et `cdsm_flush_pending_init` (jetons.c) envoient la SHM compressée+chiffrée (AES-256-CBC + zlib) aux pairs.
4. L’utilisateur lit/écrit via `shm_info->shm_ptr` en utilisant le sémaphore POSIX (documenté dans `cdsm_test_shared.h` : `cdsm_test_lock`/`cdsm_test_unlock`).

Conclusion: la bibliothèque **réalise la synchronisation distribuée annonces** (découverte, émission, réception, jeton, chiffrement) mais présente des défauts de concurrence et de robustesse — voir rapport d’audit sécurisé.

## 5. Fonctionnalités annoncées vs implémentées

| Fonctionnalité README | Implémentée ? | Commentaires |
|-----------------------|---------------|--------------|
| Découverte automatique | Oui (basique) | Pas de limitation, inefficace sur grands réseaux, pas de caching. |
| Synchronisation mémoire | **Oui** | Réception ET émission actives. Pas de cohérence forte multi-écrivains (epoch + CRC). |
| Compression | **Oui** | zlib intégré dans le chemin réseau (compress_mem.c, uncompress_mem.c). |
| Chiffrement AES-256 | **Oui** | AES-256-CBC actif. Clé/IV dérivées du token (déterministe, pas de nonce aléatoire). |
| Jeton de coordination | **Oui** | Mécanisme actif (elect, release, re-election). Ports dérivés du port de base. |
| Logs multi-niveaux | Basique | Fonctionne mais primitive. |
| Sécurité | **Partielle** | Chiffrement actif, mais clé dérivée faiblement du token, pas de MAC/HMAC, vulnérabilités CBC. |
| Tests | Partiel | `cdsm_node.c` (écriture/lecture) et `cdsm_view.c` (visualiseur). Pas de test unitaire/intégration automatisé. |
| Licence | Manquante | README dit “à compléter”. |

## 6. Problèmes techniques identifiés
- Concurrence:
  - Mutex **initialisé** (libcdsm.c:219), mais accès directs aux globals (`open_ips`, `count`) parfois sans protection — notamment dans `refresh_dsm.c` (purge_ip, ip_infos).
  - 6 bugs identifiés dans la « Gestion dynamique des nœuds » (refresh_dsm.c) — voir rapport d’audit sécurisé.
- Gestion mémoire:
  - `update_ips` relance un scan toutes les 10s; depuis la refonte, le scan utilise un pool de threads borné (`CDSM_SCAN_WORKERS`) au lieu d'un thread par IP, avec garde-fou de taille de plage (`CDSM_SCAN_MAX_HOSTS`) → plus de risque sur grandes plages.
- Réseau:
  - Aucun protocole structuré (pas d’entête taille, version, CRC transmis, identifiant de message).
  - Ports dérivés du port de base : `port` (réception SHM), `port+1` (handshake), `port+2` (jeton). Plus de port en dur (8081 supprimé).
  - Connexions bornées par timeout (`connect()` non bloquant, défaut 800 ms) dans `connect.c`; retries gérés via la file `pending_init` (échecs ré-enfilés). Pas encore de back-off ni de purge des IP durablement injoignables.
- Robustesse:
  - Pas de détection de partition réseau.
  - Pas de gestion d’échec partiel d’envoi.
  - Pré-vol au démarrage : `cdsm_init` valide le token (non vide, <= 200 caractères) puis vérifie IP locale dans le CIDR + disponibilité des ports (port, port+1, port+2) et retourne NULL avec log explicite en cas de conflit (au lieu d'un démarrage « fantôme »). Limitation assumée : un seul cluster (token+port) par processus, et un seul processus par cluster sur une machine donnée.
- Sécurité:
  - Chiffrement **actif** (AES-256-CBC, clé/IV dérivées du token).
  - Pas de MAC/HMAC → vulnérabilité CBC bit-flipping (padding oracle).
  - Jeton transmis en clair (1 octet '1') → pas d’authentification au niveau du transport.
  - CRC32 (non cryptographique) pour l’intégrité.
- API:
  - Trop minimaliste; encapsulation faible.
  - Variables globales exposées.
- Portabilité:
  - Strict Linux/POSIX (acceptable si cible). 
- Build:
  - `configure.ac` vérifie `libcrypto` mais `Makefile.am` lie aussi `-lssl`; absence de `pkg-config`.
- Qualité:
  - Absence de tests, CI, doc protocole.
  - Pas de `LICENSE`.

## 7. Niveau d’avancement
Prototype initial (~30–40% des promesses réelles). Priorité: rendre la synchronisation effective, sûre et performante.

## 8. Recommandations prioritaires
1. Fiabilisation base: init mutex, protection accès globals, réactiver `update_dsm`, protocole d’entête.
2. Scan efficace: pool de threads fixe, limitation taille plage, cache des IP actives. (FAIT — pool borné, garde-fou de plage et connect non bloquant; cache des IP actives reste à faire.)
3. Cohérence & jeton: anneau ordonné, gestion perte de jeton, intégration dans chemin d’écriture.
4. Compression+Chiffrement réels: intégrer fonctions existantes + HMAC (SHA-256) + API clé.
5. API évoluée: primitives read/write, list nodes, lock/unlock.
6. Intégrité & versioning: CRC/HMAC dans entête, version protocole.
7. Tests & CI: unités (compression, protocole), intégration (2-3 nœuds).
8. Logging amélioré: rotation, niveaux dynamiques, identifiant thread.
9. Sécurité opérationnelle: génération clé dérivée, effacement mémoire sensible.
10. Packaging: LICENSE, `pkg-config`, documentation d’architecture.

## 9. Améliorations rapides
- Initialiser mutex + utiliser pour `stop_thread` et listes.
- Réactiver fil `update_dsm`.
- Corriger hex dump dans `refresh_dsm.c` (indexation). 
- Encapsuler sem_wait/post dans petites fonctions internes.
- Introduire struct d’entête simple (magic, ver, len, crc).
- (FAIT) Remplacer tous les `sprintf` vers buffers fixes par `snprintf(..., sizeof(...), ...)` pour éviter les débordements (notamment noms SHM/sem/log dérivés du token).

## 10. Risques actuels
- Conditions de course.
- Consommation CPU/ressources sur grands réseaux.
- Incohérence silencieuse des données.
- Sur-promesse sécurité (README vs réalité).
- Difficulté d’évolution si protocole improvisé.

## 11. Feuille de route suggérée (3 itérations)
- Itération 1: stabilité (threads, diffusion, protocole brut, tests basiques).
- Itération 2: sécurité & cohérence (compression+chiffrement, jeton robuste, HMAC).
- Itération 3: API & industrialisation (interfaces enrichies, doc, CI, packaging, tests avancés).

## 12. Synthèse
Projet prometteur mais stade prototype: infrastructure de base posée mais synchronisation, sécurité et cohérence distribuée incomplètes. Prochaines étapes critiques: activer la diffusion réelle, contrôler le scan, structurer un protocole sûr, enrichir l’API.

---
Si tu veux je peux maintenant: (A) appliquer des correctifs de base, (B) esquisser le protocole binaire dans un header, ou (C) ajouter des fonctions API. Indique-moi ta priorité.
