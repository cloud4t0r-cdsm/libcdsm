#include "cdsm_common.h"
#include "cdsm_sessions.h"
#include <stdint.h>
#include "cdsm_shm.h"
#include "cdsm_proto.h"
#include "cdsm_version.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <semaphore.h>
#include <ctype.h>
#include <pthread.h>
#include <errno.h>
#include <zlib.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <string.h>
#include <openssl/crypto.h>   /* OPENSSL_cleanse (effacement du secret au cleanup) */

extern void Log(unsigned short int mode,char *message);

/* ================================================================
 * Définition unique des variables globales (déclarées extern dans cdsm_common.h)
 * ================================================================ */
atomic_int cdsm_global_stop = 0;
int has_jeton = 0;
const char *token = NULL;
const char *cidr = NULL;

/* 8b : copies possedees des chaines du cluster. cdsm_init memorisait
   simplement les pointeurs recus : l'appelant restait libre de liberer ou
   de recycler son buffer, alors que les 5 threads (scan, handshake,
   recepteur SHM, diffusion, listener jeton) lisent token/cidr pendant toute
   la vie de l'instance. La bibliotheque possede donc desormais ses propres
   copies. Les globales token/cidr peuvent designer une chaine qu'elle n'a
   PAS allouee — les tests unitaires y affectent des litteraux sans passer
   par cdsm_init — donc on ne libere jamais les globales, uniquement les
   deux pointeurs ci-dessous. */
static char *cdsm_token_owned = NULL;
static char *cdsm_cidr_owned = NULL;

/* D-13 : secret etire (voir cdsm_common.h). Zero tant que cdsm_init n'a
   pas ete appele — les fichiers qui l'utilisent ont un repli explicite. */
unsigned char cdsm_secret[CDSM_SECRET_SIZE] = {0};
/* Proto v6 : sous-clés par usage, dérivées au cdsm_init juste après le
   secret étiré. Zéro tant que l'init n'a pas abouti (repli "unknown"). */
cdsm_keys_t cdsm_keys;
int port = 0;
cdsm_shm_info_t* cdsm_current_instance = NULL;

/* Identité d'instance de ce processus : 16 octets aléatoires, régénérés à
   chaque cdsm_init(). Échangés lors du handshake, ils permettent à un pair de
   détecter un redémarrage (même IP, nouvelle instance) même si aucun scan
   réseau n'a observé l'absence du pair — cas d'un downtime plus court que
   l'intervalle de scan. */
unsigned char cdsm_local_iid[CDSM_IID_SIZE];

/* Verrou RW global — initialisé dans cdsm_init(), détruit dans cdsm_cleanup() */
pthread_rwlock_t cdsm_globals_rwlock = PTHREAD_RWLOCK_INITIALIZER;

/* Buffer de log thread-local pour éviter les data races sur un buffer statique partagé */
static __thread char buff[4096];

uint64_t cdsm_get_epoch(void) {
    if (!cdsm_current_instance) return 0;
    uint64_t val;
    pthread_mutex_lock(&cdsm_current_instance->lock);
    val = cdsm_current_instance->shm_epoch;
    pthread_mutex_unlock(&cdsm_current_instance->lock);
    return val;
}

/* ================================================================
 *  Verrou de la SHM (D-5)
 * ================================================================
 *  Remplace sem_wait/sem_post par un robust mutex logé dans le segment.
 *
 *  Le point important est EOWNERDEAD : si un thread (ou un processus) est
 *  mort en tenant le verrou, le noyau NE nous laisse pas bloquer — il nous
 *  rend la main et signale que les données sont peut-être incohérentes. On
 *  remet alors le verrou en état "consistent" et on trace l'incident. C'est
 *  exactement ce qui rend le deadlock du SESSION_CONTEXT §D-5 impossible.
 *
 *  Contre-vérifié : EOWNERDEAD est bien retourné après un kill -9, et
 *  pthread_mutex_consistent rend le verrou normalement utilisable ensuite. */

int cdsm_shm_lock(cdsm_shm_info_t *h) {
    if (!h || !h->shm_mtx) return -1;
    int rc = pthread_mutex_lock(h->shm_mtx);
    if (rc == EOWNERDEAD) {
        /* Le précédent propriétaire est mort EN TENANT le verrou : les
           données peuvent avoir été laissées à mi-écriture. On récupère la
           main (c'est le seul choix possible), on marque le verrou
           consistent, et on trace : ce n'est pas anodin et un opérateur doit
           pouvoir le voir dans les logs. */
        int cr = pthread_mutex_consistent(h->shm_mtx);
        Log(LOG_WARN, "[libcdsm.c][shm_lock] Verrou de la SHM recupere apres mort du proprietaire (EOWNERDEAD) — la section critique precedente a pu etre interrompue en cours.\n");
        if (cr != 0) {
            Log(LOG_ERR, "[libcdsm.c][shm_lock] pthread_mutex_consistent a echoue — etat du segment indetermine.\n");
            return -1;
        }
        return 0;
    }
    if (rc == ENOTRECOVERABLE) {
        /* Le verrou est définitivement corrompu : aucune reprise possible.
           On le dit clairement plutôt que de laisser croire que la SHM est
           encore exploitable. */
        Log(LOG_ERR, "[libcdsm.c][shm_lock] Verrou de la SHM irrecuperable (ENOTRECOVERABLE) — le segment doit etre considere comme perdu.\n");
        return -1;
    }
    if (rc != 0) {
        Log(LOG_ERR, "[libcdsm.c][shm_lock] pthread_mutex_lock a échoué.\n");
        return -1;
    }
    return 0;
}

int cdsm_shm_unlock(cdsm_shm_info_t *h) {
    if (!h || !h->shm_mtx) return -1;
    int rc = pthread_mutex_unlock(h->shm_mtx);
    if (rc != 0) {
        Log(LOG_ERR, "[libcdsm.c][shm_unlock] pthread_mutex_unlock a échoué.\n");
        return -1;
    }
    return 0;
}

/* Version de la bibliothèque, "MAJOR.MINOR.PATCH" */
const char *cdsm_version(void) {
    return CDSM_VERSION_STRING;
}

void cdsm_cleanup(cdsm_shm_info_t*);
cdsm_shm_info_t* cdsm_init(const char *, const char *, int, size_t ); 

/* Tente un bind temporaire sur (bind_ip|INADDR_ANY):p pour vérifier la dispo
   du port. Retourne 0 si libre, -1 sinon (errno préservé). */
static int cdsm_try_bind(const char *bind_ip, int p) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd == -1) return -1;
    int opt = 1; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in a; memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(p);
    if (bind_ip) {
        if (inet_pton(AF_INET, bind_ip, &a.sin_addr) != 1) { close(fd); errno = EINVAL; return -1; }
    } else {
        a.sin_addr.s_addr = INADDR_ANY;
    }
    int r = bind(fd, (struct sockaddr*)&a, sizeof(a));
    int saved = errno;
    close(fd);
    errno = saved;
    return r; /* 0 libre, -1 occupé */
}

/* Pré-vol : IP locale présente dans le CIDR + ports (base, base+1, base+2)
   libres sur cette machine. Retourne 0 si OK, -1 sinon (log explicite).
   Best-effort : fenêtre TOCTOU minime avant le bind réel des threads. */
static int cdsm_preflight_ports(const char *cl_cidr, int base_port) {
    extern char *find_local_ip_in_network_cidr(const char *);
    char *local = find_local_ip_in_network_cidr(cl_cidr);
    if (!local) {
        snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Aucune IP locale dans le CIDR %s — vérifie l'interface/sous-réseau.\n", cl_cidr ? cl_cidr : "(null)");
        Log(LOG_ERR,buff);
        return -1;
    }
    int rc = 0;
    if (cdsm_try_bind(local, base_port) != 0) {
        snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Port %d (réception SHM) déjà utilisé sur %s [%s] — un autre processus cdsm tourne-t-il sur ce port ?\n", base_port, local, strerror(errno));
        Log(LOG_ERR,buff); rc = -1;
    /* Depuis D-1 (handshake) et 8c (jeton), ces deux listeners se lient à
       l'IP locale du CIDR, pas à INADDR_ANY : le pre-vol doit tester ce qui
       sera réellement lié. Tester INADDR_ANY était à la fois plus strict que
       nécessaire (faux conflit avec un service sur une autre adresse locale)
       et incompatible avec plusieurs nœuds sur des IP 127.x du même hôte
       (mode loopback du harnais). */
    } else if (cdsm_try_bind(local, base_port + 1) != 0) {
        snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Port %d (handshake) déjà utilisé sur %s [%s].\n", base_port + 1, local, strerror(errno));
        Log(LOG_ERR,buff); rc = -1;
    } else if (cdsm_try_bind(local, base_port + 2) != 0) {
        snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Port %d (jeton) déjà utilisé sur %s [%s].\n", base_port + 2, local, strerror(errno));
        Log(LOG_ERR,buff); rc = -1;
    }
    free(local);
    return rc;
}

/* R-18 : le rwlock global est initialisé statiquement. On ne le réinitialise
   qu'après un cdsm_cleanup qui l'a détruit — réinitialiser un rwlock déjà
   initialisé (cas d'un init qui échoue puis est retenté) est indéfini. */
static int cdsm_rwlock_live = 1;

/* R-18 : libère les copies possédées de token/cidr et détache les globales
   qui les désignent. Utilisé par cdsm_cleanup et par tous les chemins
   d'échec de cdsm_init postérieurs à l'allocation. */
static void cdsm_release_owned_strings(void) {
    CDSM_GLOBALS_WRLOCK();
    if (token == cdsm_token_owned) token = NULL;
    if (cidr == cdsm_cidr_owned) cidr = NULL;
    free(cdsm_token_owned); cdsm_token_owned = NULL;
    free(cdsm_cidr_owned); cdsm_cidr_owned = NULL;
    CDSM_GLOBALS_WRUNLOCK();
}

// Fonction pour initialiser la mémoire partagée et démarrer le thread
/* Nom du segment SHM. En usage normal : /cdsm_shm_<empreinte>_<port>.
   Le harnais loopback (tests/netns sans user namespace) pose
   CDSM_LAB_SHM_TAG pour que plusieurs noeuds partagent le meme /dev/shm sans
   collision : le tag est restreint a [A-Za-z0-9_-] (32 max), toute autre
   valeur etant ignoree. Jamais pose en production. */
static void cdsm_build_shm_name(char *buf, size_t len, const char *fp, int p) {
    const char *tag = getenv("CDSM_LAB_SHM_TAG");
    char clean[33];
    size_t n = 0;
    if (tag) {
        for (const char *q = tag; *q && n < sizeof(clean) - 1; q++) {
            if (isalnum((unsigned char)*q) || *q == '_' || *q == '-')
                clean[n++] = *q;
        }
    }
    clean[n] = '\0';
    if (n > 0) snprintf(buf, len, "/cdsm_shm_%s_%d_%s", fp, p, clean);
    else       snprintf(buf, len, "/cdsm_shm_%s_%d", fp, p);
}

cdsm_shm_info_t* cdsm_init(const char * cl_token,const char * cl_network,int cl_port,size_t size) {
    char shm_name[BUFLEN1];
    char shm_fp[65];

    /* R-18 : un seul cluster par processus. Refuser un second init tant que
       le premier n'a pas été nettoyé évite de réinitialiser le rwlock en
       cours d'usage et de laisser les threads de l'ancienne instance lire des
       globales remplacées. */
    if (cdsm_current_instance) {
        Log(LOG_ERR, "[libcdsm.c][cdsm_init] Une instance est déjà active — appeler cdsm_cleanup() avant un nouveau cdsm_init().");
        return NULL;
    }

    if (!cdsm_rwlock_live) {
        if (pthread_rwlock_init(&cdsm_globals_rwlock, NULL) != 0) {
            Log(LOG_ERR, "[libcdsm.c][cdsm_init] Initialisation du rwlock global impossible — initialisation refusée.");
            return NULL;
        }
        cdsm_rwlock_live = 1;
    }

    /* Identité d'instance : régénérée à chaque init pour que deux processus
       ne puissent jamais être confondus (détection de redémarrage). */
    if (cdsm_generate_nonce(cdsm_local_iid) != 0) {
        Log(LOG_ERR, "[libcdsm.c][cdsm_init] Generation de l'identite d'instance impossible — initialisation refusee.");
        return NULL;
    }

    /* R-18 : valider AVANT de copier/assigner les globales. Un refus ne
       laisse alors ni copie allouée ni globale pointant sur une chaîne qui
       va être libérée. Les logs de validation précèdent l'étirement du
       secret et atterrissent donc dans libcdsmlog_unknown.log (documenté). */

    /* Validation du token : non vide et <= CDSM_TOKEN_MAXLEN caractères.
       Le token nomme SHM/sémaphore/logs et dérive la clé/IV ; une longueur
       bornée évite toute troncature des noms dérivés. */
    if (!cl_token || cl_token[0] == '\0') {
        Log(LOG_ERR, "[libcdsm.c][cdsm_init] Token NULL ou vide — initialisation refusée.");
        return NULL;
    }
    if (strlen(cl_token) > CDSM_TOKEN_MAXLEN) {
        snprintf(buff, sizeof(buff), "[libcdsm.c][cdsm_init] Token trop long (%zu caractères, max %d) — initialisation refusée.\n", strlen(cl_token), CDSM_TOKEN_MAXLEN);
        Log(LOG_ERR, buff);
        return NULL;
    }

    /* Validation du CIDR : NULL ou vide refuse l'initialisation. Sans ce
       garde-fou, le NULL partait dans find_local_ip_in_network_cidr ->
       strncpy(dst, NULL) -> SEGV. Oracle : tests/unit/test_init_args. */
    if (!cl_network || cl_network[0] == '\0') {
        Log(LOG_ERR, "[libcdsm.c][cdsm_init] CIDR NULL ou vide — initialisation refusée.");
        return NULL;
    }

    /* R-7 : le cluster utilise port, port+1 et port+2. Un port hors
       [1, 65533] déborde en 16 bits dans htons() (65534 -> +2 = 65536 -> 0)
       et les listeners/connect viseraient alors un port différent de celui
       annoncé. Refus explicite avant l'étirement Argon2id (coût inutile). */
    if (cl_port < 1 || cl_port > 65533) {
        snprintf(buff, sizeof(buff), "[libcdsm.c][cdsm_init] Port %d invalide (attendu 1..65533 pour que port+1 et port+2 tiennent dans [1,65535]) — initialisation refusée.\n", cl_port);
        Log(LOG_ERR, buff);
        return NULL;
    }

    /* R-8 : une SHM nulle ne peut pas être décompressée (destLen=0) et une
       SHM au-delà de CDSM_MAX_PLAIN_SIZE est refusée par la couche crypto à
       chaque diffusion : le nœud semblerait démarrer mais ne convergerait
       jamais. On refuse à l'init plutôt que de le découvrir en production. */
    if (size == 0) {
        Log(LOG_ERR, "[libcdsm.c][cdsm_init] shm_size nul — initialisation refusée.");
        return NULL;
    }
    if (size > (size_t)CDSM_MAX_PLAIN_SIZE) {
        snprintf(buff, sizeof(buff), "[libcdsm.c][cdsm_init] shm_size trop grand (%zu > %llu octets, CDSM_MAX_PLAIN_SIZE) — initialisation refusée.\n", size, (unsigned long long)CDSM_MAX_PLAIN_SIZE);
        Log(LOG_ERR, buff);
        return NULL;
    }

    /* 8b : les chaines recues sont copiees (voir cdsm_token_owned). Une seule
       instance etant active (garde ci-dessus), cette copie remplace celle de
       l'instance precedente, deja liberee par cdsm_cleanup(). */
    char *copy_token = strdup(cl_token);
    char *copy_cidr  = strdup(cl_network);
    if (!copy_token || !copy_cidr) {
        free(copy_token);
        free(copy_cidr);
        Log(LOG_ERR, "[libcdsm.c][cdsm_init] Allocation des chaines du cluster impossible — initialisation refusée.");
        return NULL;
    }

    CDSM_GLOBALS_WRLOCK();
    free(cdsm_token_owned);
    free(cdsm_cidr_owned);
    cdsm_token_owned = copy_token;
    cdsm_cidr_owned = copy_cidr;
    token=copy_token;
    cidr=copy_cidr;
    port=cl_port;
    has_jeton=0;
    CDSM_GLOBALS_WRUNLOCK();

    /* D-13/A : étirement du token en secret de cluster (Argon2id depuis v7,
       PBKDF2-HMAC-SHA256 en v4-v6 ; sel = CIDR normalisé + port). Placé ici :
       après les validations (le sel
       doit être valide) et AVANT le premier Log de la voie normale (le nom des
       fichiers de log est dérivé du secret — plus du token brut) et avant tout
       thread. Coût unique ~0,4 s au démarrage ; zéro par handshake, car le
       scan sonde chaque IP du CIDR et un KDF lent par handshake casserait la
       découverte.
       L'oracle de brute-force hors-ligne (échantillon handshake/frame/jeton
       capturé, vérification en un SHA-256 par candidat) devient : refaire
       l'étirement Argon2id par candidat — coût mémoire et temps prohibitif. */
    if (cdsm_stretch_secret(cl_token, cl_network, cl_port, cdsm_secret) != 0) {
        snprintf(buff, sizeof(buff), "[libcdsm.c][cdsm_init] Etirement du token impossible (CIDR invalide ou Argon2id en echec) — initialisation refusee.\n");
        Log(LOG_ERR, buff);
        cdsm_release_owned_strings();
        return NULL;
    }

    /* Proto v6 : arbre de clés. Chaque usage a sa propre sous-clé (handshake,
       canal jeton, noms) ; le secret étiré ne sert plus directement. Déplacé
       ici, avant tout usage (noms de fichiers de log, threads, scan). */
    if (cdsm_derive_subkeys(cdsm_secret, CDSM_SECRET_SIZE, &cdsm_keys) != 0) {
        Log(LOG_ERR, "[libcdsm.c][cdsm_init] Derivation des sous-cles impossible — initialisation refusee.");
        cdsm_release_owned_strings();
        return NULL;
    }

    /* R-12 : le nom du segment est dérivé du secret étiré, plus du token.
       /dev/shm est listable : le token ne doit pas y être lisible. */
    if (cdsm_secret_fingerprint(shm_fp) != 0) {
        Log(LOG_ERR, "[libcdsm.c][cdsm_init] Empreinte du secret indisponible — initialisation refusée.");
        cdsm_release_owned_strings();
        return NULL;
    }

    /* D-13/E : l'étirement ralentit le brute-force, il ne rend pas un token
       faible sûr. Avertir quand le profil ressemble à un mot de passe humain. */
    if (cdsm_token_is_weak(cl_token)) {
        Log(LOG_WARN, "[libcdsm.c][cdsm_init] Token faible (court ou peu de classes de caracteres) : l'etirement Argon2id ralentit le brute-force mais ne le rend pas impossible — generer un token aleatoire (ex. `openssl rand -hex 32`) fortement recommande.\n");
    }

    snprintf(buff, sizeof(buff), "[libcdsm.c][cdsm_init] libcdsm %s (protocole v%d) — démarrage (cidr=%s, port=%d, shm_size=%zu).\n", cdsm_version(), CDSM_PROTO_VERSION, cl_network ? cl_network : "(null)", cl_port, size);
    Log(LOG_INFO, buff);

    /* Pré-vol : effectué après l'affectation du global `token` (pour que les logs
       aillent dans le bon fichier) mais AVANT toute création de SHM/sémaphore
       (donc aucune ressource potentiellement partagée à nettoyer en cas d'échec).
       Échec rapide et explicite si aucune IP locale n'est dans le CIDR ou si les
       ports du cluster (port, port+1, port+2) sont déjà pris sur cette machine. */
    if (cdsm_preflight_ports(cl_network, cl_port) != 0) {
        cdsm_release_owned_strings();
        return NULL;
    }

    /* Nom dérivé du secret (token + CIDR + port) et du port (R-12). Le token
       n'y apparaît plus ; deux clusters de même token mais de ports distincts
       restent séparés, et l'identité de co-location (même secret + même port)
       est inchangée pour les nœuds correctement configurés. */
    cdsm_build_shm_name(shm_name, sizeof(shm_name), shm_fp, cl_port);

    /* calloc et non malloc : les champs pthread_t des threads non encore
       crees doivent valoir 0, sinon le label err_init appelle
       pthread_cancel sur des valeurs non initialisees (reproduit : SEGV,
       oracle tests/unit/test_init_fail_threads). Zero aussi shm_sem,
       contractuellement NULL depuis v2. */
    cdsm_shm_info_t* shm_info = calloc(1, sizeof(cdsm_shm_info_t));
    if (!shm_info) {
        snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Allocation de l'instance impossible [%s]\n", strerror(errno));
        Log(LOG_ERR,buff);
        cdsm_release_owned_strings();
        return NULL;
    }

    /* Le segment contient l'en-tête interne (verrou D-5) PUIS les données de
       l'application. `size` est la taille demandée par l'appelant : on
       agrège la taille de l'en-tête. */
    size_t total = size + CDSM_SHM_HEADER_SIZE;

    // Création de la mémoire partagée (0600 : accès propriétaire uniquement)
    int shm_fd = shm_open(shm_name, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (shm_fd == -1) {
        snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] shm_open(%s) impossible [%s]\n", shm_name, strerror(errno));
        Log(LOG_ERR,buff);
        free(shm_info);
        cdsm_release_owned_strings();
        return NULL;
    }

    /* D-14 : ne toucher la taille que si nécessaire. Le pré-vol des ports
       garantit qu'aucun processus VIVANT ne détient ce couple (token, port) :
       un segment existant est un reste d'arrêt brutal et la remise à zéro est
       légitime (décision SESSION_CONTEXT §5) — mais un redimensionnement doit
       être visible au log, et un ftruncate de même taille est du bruit. */
    struct stat stab;
    off_t old_size = 0;
    if (fstat(shm_fd, &stab) == 0) old_size = stab.st_size;
    if (old_size != (off_t)total) {
        if (old_size > 0) {
            snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Segment existant redimensionne (%lld -> %zu octets) — reste d'un arret brutal, etat remis a zero.\n", (long long)old_size, total);
            Log(LOG_WARN,buff);
        }
        if (ftruncate(shm_fd, (off_t)total) == -1) {
            snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] ftruncate(%zu) impossible [%s]\n", total, strerror(errno));
            Log(LOG_ERR,buff);
            shm_unlink(shm_name);
            close(shm_fd);
            free(shm_info);
            cdsm_release_owned_strings();
            return NULL;
        }
    }

    // Mapping de la mémoire partagée
    shm_info->shm_ptr = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (shm_info->shm_ptr == MAP_FAILED) {
        snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] mmap(%zu) impossible [%s]\n", total, strerror(errno));
        Log(LOG_ERR,buff);
        shm_unlink(shm_name);
        close(shm_fd);
        free(shm_info);
        cdsm_release_owned_strings();
        return NULL;
    }

    /* En-tête interne : le robust mutex du segment (D-5).
       Il est (re)posé à CHAQUE cdsm_init, ce qui referme le deadlock décrit
       dans SESSION_CONTEXT §D-5. Un sémaphore POSIX nommé, lui, survivait au
       processus dans /dev/shm et restait à 0 après un kill -9 : tous les
       threads internes ET l'application se bloquaient alors à jamais.
       Ici le verrou vit dans le segment — détruit avec lui, recréé au
       démarrage — et un propriétaire mort est signalé EOWNERDEAD par le
       noyau au lieu de bloquer. */
    cdsm_shm_header_t *hdr = (cdsm_shm_header_t *)shm_info->shm_ptr;
    /* D-14 : premier usage du champ data_size de l'en-tete — si le segment
       existait deja avec notre magic et une taille utile differente, c'est
       l'application qui a change de taille entre deux demarrages : l'etat
       est ecarte (legitime, §5) mais la ligne doit tracer le changement.
       Garde : on ne lit l'en-tete que si l'ancienne taille le permettait. */
    if (old_size >= (off_t)CDSM_SHM_HEADER_SIZE &&
        hdr->magic == CDSM_SHM_MAGIC && hdr->data_size != size) {
        snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Taille utile du segment changee (%zu -> %zu octets) — donnees precedentes ecartees.\n", hdr->data_size, size);
        Log(LOG_WARN,buff);
    }
    memset(hdr, 0, CDSM_SHM_HEADER_SIZE);

    pthread_mutexattr_t mattr;
    int attr_init_ok = (pthread_mutexattr_init(&mattr) == 0);
    int attr_rc = attr_init_ok ? pthread_mutexattr_setpshared(&mattr, PTHREAD_PROCESS_SHARED) : ENOMEM;
    if (attr_rc == 0) attr_rc = pthread_mutexattr_setrobust(&mattr, PTHREAD_MUTEX_ROBUST);
    if (attr_rc == 0) attr_rc = pthread_mutex_init(&hdr->shm_mtx, &mattr);
    /* Le robust mutex conditionne toute la garantie D-5 : s'il est
       indisponible, on refuse l'initialisation plutôt que de laisser
       l'appelant croire que ses écritures sont protégées. */
    if (attr_rc != 0) {
        Log(LOG_ERR, "[libcdsm.c][cdsm_init] Impossible d initialiser le robust mutex du segment — initialisation refusee.");
        /* L'attribut ne se detruit que s'il a ete cree avec succes :
           l'ancienne condition `attr_rc == 0` dans cette branche d'erreur
           etait toujours fausse (fuite de mattr). */
        if (attr_init_ok) pthread_mutexattr_destroy(&mattr);
        munmap(shm_info->shm_ptr, total);
        shm_unlink(shm_name);
        close(shm_fd);
        free(shm_info);
        cdsm_release_owned_strings();
        return NULL;
    }
    pthread_mutexattr_destroy(&mattr);

    hdr->magic     = CDSM_SHM_MAGIC;
    hdr->version   = CDSM_SHM_VERSION;
    hdr->data_size = size;
    hdr->reserved  = 0;

    /* shm_ptr pointe sur les DONNÉES de l'application, jamais sur l'en-tête :
       la disposition mémoire vue par l'appelant est inchangée. */
    shm_info->shm_ptr = (void *)((unsigned char *)shm_info->shm_ptr + CDSM_SHM_HEADER_SIZE);
    shm_info->shm_mtx = &hdr->shm_mtx;   /* usage interne, cf. cdsm_shm_lock */

    /* Réinitialisation proactive du segment :
       Objectif: éviter de relire des valeurs résiduelles si un précédent
       processus s'est terminé brutalement sans cdsm_cleanup.
       Le vrai contenu cohérent sera ensuite reçu (snapshot) si d'autres
       noeuds existent; sinon, on part d'un état propre vide.
       On ne touche QUE les données : l'en-tête et son verrou viennent d'être
       posés. */
    memset(shm_info->shm_ptr, 0, size);

    // Fermeture du descripteur de fichier
    close(shm_fd);
    shm_fd = -1;  /* deja ferme : les chemins d'erreur posterieurs (epoch,
                     threads, err_init) ne doivent surtout pas le refermer —
                     un second close pourrait fermer un fd reellement
                     reutilise entre temps (socket d'un thread). */

    // Initialisation des champs
    shm_info->shm_size = size;
    shm_info->stop_thread = 0;
    cdsm_global_stop = 0;
    shm_info->listener_fd = -1;
    shm_info->token_listener_fd = -1;
    shm_info->handshake_listener_fd = -1;
    shm_info->pending_init = NULL;
    shm_info->pending_init_count = 0;
    shm_info->pending_init_capacity = 0;
    /* Epoch initiale aléatoire (64 bits) pour éviter les collisions d'epoch
       lors d'un redémarrage rapide (problème "collision d'epoch").
       Au lieu de toujours démarrer à 1, on tire un 64 bits aléatoire non nul :
       collision quasi impossible (2^-64). */
    if (cdsm_generate_random_u64((uint64_t *)&shm_info->shm_epoch) != 0) {
        snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Impossible de generer l epoch initiale aleatoire\n");
        Log(LOG_ERR,buff);
        munmap((unsigned char *)shm_info->shm_ptr - CDSM_SHM_HEADER_SIZE, total);
        shm_unlink(shm_name);
        if (shm_fd >= 0) close(shm_fd);
        free(shm_info);
        cdsm_release_owned_strings();
        return NULL;
    }
    shm_info->initial_populate_done = 0;
    shm_info->shm_initialized = 0;
    shm_info->first_scan_done = 0;
    if (pthread_mutex_init(&shm_info->lock, NULL) != 0) {
        snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] pthread_mutex_init(lock) impossible [%s]\n", strerror(errno));
        Log(LOG_ERR,buff);
        /* shm_ptr a déjà été décalé sur les données : on repart de l'en-tête
           pour désmapper la TOTALITE (en-tête + données). */
        munmap((unsigned char *)shm_info->shm_ptr - CDSM_SHM_HEADER_SIZE, total);
        shm_unlink(shm_name);
        free(shm_info);
        cdsm_release_owned_strings();
        return NULL;
    }

    /* Le sémaphore nommé a disparu (D-5) : le verrou vit dans le segment,
       il n'y a donc plus rien à ouvrir ici. shm_sem reste NULL, et
       shm_mtx pointe sur le robust mutex posé plus haut. */

    // Démarrage des threads (diffusion, réception, scan IPs)
    int rc;
    extern void* cdsm_handshake_listener_thread(void*);
    rc = pthread_create(&shm_info->token_thread, NULL, token_listener_thread, shm_info);
    if (rc != 0) { Log(LOG_ERR, "[libcdsm.c][cdsm_init] pthread_create token_thread echoue"); goto err_init; }
    rc = pthread_create(&shm_info->handshake_thread, NULL, cdsm_handshake_listener_thread, shm_info);
    if (rc != 0) { Log(LOG_ERR, "[libcdsm.c][cdsm_init] pthread_create handshake_thread echoue"); goto err_init; }
    rc = pthread_create(&shm_info->shm_thread, NULL, update_dsm, shm_info);
    if (rc != 0) { Log(LOG_ERR, "[libcdsm.c][cdsm_init] pthread_create shm_thread echoue"); goto err_init; }
    rc = pthread_create(&shm_info->shm_thread2, NULL, update_shm, shm_info);
    if (rc != 0) { Log(LOG_ERR, "[libcdsm.c][cdsm_init] pthread_create shm_thread2 echoue"); goto err_init; }
    rc = pthread_create(&shm_info->shm_thread3, NULL, update_ips, shm_info);
    if (rc != 0) { Log(LOG_ERR, "[libcdsm.c][cdsm_init] pthread_create shm_thread3 echoue"); goto err_init; }

    /* (comparateur ip déjà défini dans scanlan.c pour qsort; ici on suppose tri déjà cohérent) */

    /* Scan initial synchronisé (accélère la prise de décision d'initialisation).
       On exécute une passe de scan ici pour peupler immédiatement la table
       des pairs sans attendre le premier cycle du thread périodique. */
    extern cdsm_peer_t *generate_peers(const char *net_cidr, int port, int* out_count);
    if (cidr && port > 0) {
        int initial_count = 0;
        cdsm_peer_t *initial_peers = generate_peers(cidr, port, &initial_count);
        if (initial_peers) {
            int needs_cnt = 0, any_added = 0;
            char **needs = NULL;
            CDSM_GLOBALS_WRLOCK();
            needs = cdsm_peers_replace_locked(initial_peers, initial_count,
                                              &needs_cnt, &any_added);
            int n = cdsm_peer_count;
            CDSM_GLOBALS_WRUNLOCK();
            /* La table est désormais la propriétaire de initial_peers.
               `needs` ne contient que des IPrees (table vide au 1er init). */
            for (int i = 0; i < needs_cnt; i++) free(needs[i]);
            free(needs);

            pthread_mutex_lock(&shm_info->lock);
            if (!shm_info->first_scan_done) shm_info->first_scan_done = 1;
            pthread_mutex_unlock(&shm_info->lock);
            snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Scan initial effectué (%d hôtes détectés).\n", n);
	    Log(LOG_INFO,buff);
        } else {
            snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Scan initial impossible (generate_peers a retourné NULL).\n");
	    Log(LOG_INFO,buff);
        }
    }

    // Enregistrer instance globale pour fonctions auxiliaires (pending init)
    extern cdsm_shm_info_t* cdsm_current_instance;
    cdsm_current_instance = shm_info;

    /* Attente bloquante : si ce n'est pas (seul ou IP minimale) et que la SHM n'a pas encore
       été initialisée par un snapshot reçu, on attend. */
    extern char *find_local_ip_in_network_cidr(const char *);
    unsigned int spin_ms = 0;
    /* Filet de sécurité : sans lui, un noeud dont cluster ne le repousse
       jamais de snapshot (pair mort sans scan intermédiaire, perte de jeton,
       partition réseau) resterait bloqué ICI pour toujours, en silence, avec
       une SHM vide et un pointeur valide. Timeout configurable. */
    const char *tv_env = getenv("CDSM_INIT_TIMEOUT_MS");
    unsigned long init_timeout_ms = 30000UL;   /* défaut 30 s */
    if (tv_env && *tv_env) {
        char *end = NULL;
        long v = strtol(tv_env, &end, 10);
        if (end != tv_env && v > 0 && v <= 3600000L) init_timeout_ms = (unsigned long)v;
    }

    /* R-35 : le log final doit utiliser une valeur capturee sous verrou,
       pas relire shm_initialized apres la boucle : update_dsm/refresh_shm
       peuvent l'ecrire en parallele (course TSan). */
    int initialized = 0;
    int first_scan_local = 0;
    while (1) {
        pthread_mutex_lock(&shm_info->lock);
        initialized = shm_info->shm_initialized;
        first_scan_local = shm_info->first_scan_done;
        pthread_mutex_unlock(&shm_info->lock);
        if (initialized) break;
        if (cdsm_global_stop) break;

        if (spin_ms >= init_timeout_ms) {
            snprintf(buff,sizeof(buff),
                     "[libcdsm.c][cdsm_init] TIMEOUT d'initialisation (%lu ms, CDSM_INIT_TIMEOUT_MS) — "
                     "aucun snapshot recu du cluster. Etat local potentiellement non initialise.\n",
                     init_timeout_ms);
            Log(LOG_ERR,buff);
            /* On rend la main pour que l'appelant puisse constater l'échec
               au lieu de rester bloqué indéfiniment. */
            break;
        }

        CDSM_GLOBALS_RDLOCK();
        int local_count = cdsm_peer_count;
        CDSM_GLOBALS_RDUNLOCK();

        if (local_count <= 1 && first_scan_local) break;
        /* Vérifier si nous sommes l'IP minimale (détenteur initial potentiel du jeton) */
        char *local = find_local_ip_in_network_cidr(cidr);
        int is_min = 0;
        CDSM_GLOBALS_RDLOCK();
        if (local && cdsm_peer_count > 0) {
            const char *min_ip = cdsm_peers[0].ip;   /* table triée par IP */
            if (min_ip && strcmp(local, min_ip) == 0) is_min = 1;
        }
        CDSM_GLOBALS_RDUNLOCK();
        if (local) free(local);
        if (is_min) break; /* nous allons produire l'init à la première mutation */
        /* Sinon on attend qu'un snapshot arrive */
        if ((spin_ms % 10000) == 0) {
            snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Attente initialisation SHM distante (elapsed=%u ms, epoch=%llu) ...\n", spin_ms, (unsigned long long)cdsm_get_epoch());
	    Log(LOG_INFO,buff);
        }
        usleep(100000); /* 100 ms */
        spin_ms += 100;
    }
    if (initialized){
        snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Initialisation SHM confirmée (epoch=%llu).\n", (unsigned long long)cdsm_get_epoch());
	Log(LOG_INFO,buff);
    }
    else{
        snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Attente de première mutation locale ou snapshot distant (shm_initialized=0, epoch=%llu).\n", (unsigned long long)cdsm_get_epoch());
	Log(LOG_INFO,buff);
    }
    return shm_info;

err_init:
    /* Nettoyage en cas d'échec d'initialisation après création de threads.
       Les champs pthread_t non crees valent 0 (calloc) : les gards ci-dessous
       les sautent au lieu d'annuler une valeur garbage (SEGV reproduit). */
    if (shm_info->token_thread) pthread_cancel(shm_info->token_thread);
    if (shm_info->handshake_thread) pthread_cancel(shm_info->handshake_thread);
    if (shm_info->shm_thread) pthread_cancel(shm_info->shm_thread);
    if (shm_info->shm_thread2) pthread_cancel(shm_info->shm_thread2);
    if (shm_info->shm_thread3) pthread_cancel(shm_info->shm_thread3);
    if (shm_info->shm_mtx) pthread_mutex_destroy(shm_info->shm_mtx);
    /* err_init n'est atteignable qu'apres la reussite de
       pthread_mutex_init(&lock) : le detruire inconditionnellement est
       correct. L'ancien test `lock.__data.__owner` accedait aux champs
       internes de glibc et ne prouvait rien. */
    pthread_mutex_destroy(&shm_info->lock);
    munmap((unsigned char *)shm_info->shm_ptr - CDSM_SHM_HEADER_SIZE, total);
    shm_unlink(shm_name);
    if (shm_fd >= 0) close(shm_fd);
    free(shm_info);
    cdsm_release_owned_strings();
    return NULL;
}

int cdsm_set_merge_fn(cdsm_shm_info_t *h, cdsm_merge_fn_t fn, void *ctx) {
    if (!h) return -1;
    pthread_mutex_lock(&h->lock);
    h->merge_fn = fn;
    h->merge_ctx = ctx;
    /* En mode merge, le CRC distant n'est plus la référence d'écho : on
       laisse update_dsm décider sur le CRC courant après fusion. */
    if (fn) h->remote_crc_valid = 0;
    pthread_mutex_unlock(&h->lock);
    return 0;
}

// Fonction pour arrêter le thread et nettoyer les ressources
void cdsm_cleanup(cdsm_shm_info_t* shm_info) {
    char shm_name[BUFLEN1];
    char shm_fp[65];
    int have_shm_name = 0;
    /* R-12 : nom dérivé du secret étiré (pas du token) + port. Le secret est
       encore disponible ici : il n'est effacé qu'en fin de cleanup.
       R-20 : ne rien construire si l'instance est absente. */
    if (shm_info && cdsm_secret_fingerprint(shm_fp) == 0) {
        cdsm_build_shm_name(shm_name, sizeof(shm_name), shm_fp, port);
        have_shm_name = 1;
    }

    if (shm_info) {
    cdsm_global_stop = 1;
    pthread_mutex_lock(&shm_info->lock);
        shm_info->stop_thread = 1; // Signaler l'arrêt des threads
        pthread_mutex_unlock(&shm_info->lock);

        shm_info->stop_thread = 1; // Signaler l'arrêt du thread
        /* Fermeture directe du listener pour réveiller select.
           R-33 : échange atomique — update_shm() peut être dans select/accept
           sur ce fd ; un seul des deux threads doit le fermer (course TSan). */
        int lfd = atomic_exchange(&shm_info->listener_fd, -1);
        if (lfd > 0) close(lfd);
    pthread_join(shm_info->shm_thread, NULL);  // Attendre la fin du thread 1
    pthread_join(shm_info->shm_thread2, NULL); // Attendre la fin du thread 2
    pthread_join(shm_info->shm_thread3, NULL); // Attendre la fin du thread 3
    pthread_join(shm_info->token_thread, NULL); // Attendre fin listener jeton
    pthread_join(shm_info->handshake_thread, NULL); // Attendre fin listener handshake

        // Nettoyage des ressources
        cdsm_peers_free();
        /* Proto v6 : les clés de session éphémères ne survivent pas à
           l'arrêt (effacement complet de la table). */
        cdsm_sessions_free();
        /* R-28 : compteurs d'observabilité, lecture après join (plus aucun
           thread ne les incrémente). */
        snprintf(buff,sizeof(buff),
                 "[libcdsm.c][cleanup] stats: snapshots_envoyes=%lu, recus=%lu, trames_rejetees=%lu, echecs_dechiffrement=%lu, echos_evites=%lu, handshakes_limites=%lu, handshakes_hors_psk=%lu, trames_sans_session=%lu, deltas_envoyes=%lu, deltas_recus=%lu\n",
                 shm_info->stat_snapshots_sent, shm_info->stat_snapshots_recv,
                 shm_info->stat_frames_rejected, shm_info->stat_decrypt_fail,
                 shm_info->stat_echo_skipped, shm_info->stat_handshake_throttled,
                 shm_info->stat_handshake_tag_rejects, shm_info->stat_frames_no_session,
                 shm_info->stat_delta_sent, shm_info->stat_delta_recv);
        Log(LOG_INFO,buff);
    pthread_mutex_destroy(&shm_info->lock);
        /* D-5 : le robust mutex vit dans le segment, il est détruit avec
           lui — pas de sem_close/sem_unlink, et rien à libérer ici. */
        if (shm_info->shm_mtx) {
            pthread_mutex_destroy(shm_info->shm_mtx);
            shm_info->shm_mtx = NULL;
        }
        /* shm_ptr pointe sur les données : on repart de l'en-tête pour
           désmapper la totalité mmapée. */
        munmap((unsigned char *)shm_info->shm_ptr - CDSM_SHM_HEADER_SIZE,
               shm_info->shm_size + CDSM_SHM_HEADER_SIZE);
        if (have_shm_name) shm_unlink(shm_name);
        if (shm_info->pending_init) {
            for (int i=0;i<shm_info->pending_init_count;i++) free(shm_info->pending_init[i]);
            free(shm_info->pending_init);
        }
        /* R-1 : la globale ne doit pas survivre a l'instance. Sans cela,
           cdsm_get_epoch()/cdsm_enqueue_pending_init() apres cleanup
           dereferencent de la memoire liberee, et un second cdsm_init ne
           reprend pas possession des copies token/cidr (fuite + dangling). */
        if (cdsm_current_instance == shm_info) cdsm_current_instance = NULL;
        free(shm_info); // Libérer le tableau des ips du cluster
        /* R-1 (hygiène) : aucun état de jeton d'une instance morte ne doit
           influencer la suivante (réélection immédiate sur un timestamp périmé). */
        has_jeton = 0;
        cdsm_last_token_sent = 0;
        cdsm_last_token_recv = 0;
        }
    /* 8b : les 5 threads sont joints, plus personne ne lit token/cidr. On
       ne detache que ce qui designe nos propres copies — un appelant (ou un
       test) a pu y affecter entre-temps une chaine qui ne nous appartient
       pas : la liberer serait un free() sur de la memoire d'autrui.
       Si une instance est encore active (cdsm_cleanup(NULL) sur un cluster
       vivant), on ne touche ni aux chaines ni au rwlock ni au secret. */
    if (cdsm_rwlock_live && !cdsm_current_instance) {
        cdsm_release_owned_strings();
        /* D-13 : effacer le secret étiré quand le cluster se ferme. Depuis 8b
           la bibliotheque possede une copie du token (liberee au-dessus) ; la
           chaine d'origine reste la propriete de l'appelant et n'est pas
           nettoyee. */
        OPENSSL_cleanse(cdsm_secret, sizeof(cdsm_secret));
        /* Proto v6 : les sous-clés dérivées s'effacent avec le secret. */
        OPENSSL_cleanse(&cdsm_keys, sizeof(cdsm_keys));
        /* R-18 : destroy une seule fois ; un second cdsm_cleanup(NULL) ne doit
           pas détruire un rwlock déjà détruit (UB). */
        pthread_rwlock_destroy(&cdsm_globals_rwlock);
        cdsm_rwlock_live = 0;
    }
}

/*int main() {
    // Initialisation de la mémoire partagée
    cdsm_shm_info_t* shm_info = cdsm_init(sizeof(int));
    if (!shm_info) {
        return EXIT_FAILURE;
    }

    // Exemple d'utilisation : lire la valeur du compteur
    int* counter = (int*) shm_info->shm_ptr;
    *counter = 0; // Initialisation

    // Laisser le thread s'exécuter pendant un moment
    sleep(200);

    // Nettoyage
    cdsm_cleanup(shm_info);

    return EXIT_SUCCESS;
}*/

