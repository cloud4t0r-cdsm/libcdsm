#include "cdsm_common.h"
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
#include <pthread.h>
#include <errno.h>
#include <zlib.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <string.h>

extern void Log(unsigned short int mode,char *message);

/* ================================================================
 * Définition unique des variables globales (déclarées extern dans cdsm_common.h)
 * ================================================================ */
volatile int cdsm_global_stop = 0;
int has_jeton = 0;
const char *token = NULL;
const char *cidr = NULL;
int port = 0;
int count = 0;
char **open_ips = NULL;
cdsm_shm_info_t* cdsm_current_instance = NULL;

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

/* Version de la bibliothèque, "MAJOR.MINOR.PATCH" */
const char *cdsm_version(void) {
    return CDSM_VERSION_STRING;
}

/* Comparateur lexicographique d'IPs (chaînes) pour qsort */
static int cmp_ip_ptr(const void *a, const void *b) {
    const char *const *ia = (const char *const *)a;
    const char *const *ib = (const char *const *)b;
    return strcmp(*ia, *ib);
}


void cdsm_cleanup(cdsm_shm_info_t*);
cdsm_shm_info_t* cdsm_init(const char *, const char *, int, size_t ); 

/* Tente un bind temporaire sur (bind_ip|INADDR_ANY):p pour vérifier la dispo
   du port. Retourne 0 si libre, -1 sinon (errno préservé). */
static int cdsm_try_bind(const char *bind_ip, int p) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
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
    } else if (cdsm_try_bind(NULL, base_port + 1) != 0) {
        snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Port %d (handshake) déjà utilisé [%s].\n", base_port + 1, strerror(errno));
        Log(LOG_ERR,buff); rc = -1;
    } else if (cdsm_try_bind(NULL, base_port + 2) != 0) {
        snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Port %d (jeton) déjà utilisé [%s].\n", base_port + 2, strerror(errno));
        Log(LOG_ERR,buff); rc = -1;
    }
    free(local);
    return rc;
}

// Fonction pour initialiser la mémoire partagée et démarrer le thread
cdsm_shm_info_t* cdsm_init(const char * cl_token,const char * cl_network,int cl_port,size_t size) {
    char shm_name[BUFLEN1];
    char sem_name[BUFLEN1];

    /* Initialiser le rwlock global (PTHREAD_RWLOCK_INITIALIZER suffit pour les statiques,
       mais on le réinitialise proprement au cas où cdsm_cleanup aurait été appelé avant) */
    pthread_rwlock_init(&cdsm_globals_rwlock, NULL);

    CDSM_GLOBALS_WRLOCK();
    token=cl_token;
    cidr=cl_network;
    port=cl_port;
    count=0;
    has_jeton=0;
    if (open_ips) { /* nettoyage si réutilisation */
        /* count est déjà 0 ici, pas de free nécessaire */
    }
    open_ips=NULL;
    CDSM_GLOBALS_WRUNLOCK();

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

    snprintf(buff, sizeof(buff), "[libcdsm.c][cdsm_init] libcdsm %s (protocole v%d) — démarrage (cidr=%s, port=%d, shm_size=%zu).\n", cdsm_version(), CDSM_PROTO_VERSION, cl_network ? cl_network : "(null)", cl_port, size);
    Log(LOG_INFO, buff);

    /* Pré-vol : effectué après l'affectation du global `token` (pour que les logs
       aillent dans le bon fichier) mais AVANT toute création de SHM/sémaphore
       (donc aucune ressource potentiellement partagée à nettoyer en cas d'échec).
       Échec rapide et explicite si aucune IP locale n'est dans le CIDR ou si les
       ports du cluster (port, port+1, port+2) sont déjà pris sur cette machine. */
    if (cdsm_preflight_ports(cl_network, cl_port) != 0) {
        return NULL;
    }

    snprintf(shm_name,sizeof(shm_name),"/cdsm_shm_%s",token);
    snprintf(sem_name,sizeof(sem_name),"/cdsm_sem_%s",token);

    cdsm_shm_info_t* shm_info = malloc(sizeof(cdsm_shm_info_t));
    if (!shm_info) {
        perror("malloc");
        return NULL;
    }

    // Création de la mémoire partagée
    int shm_fd = shm_open(shm_name, O_RDWR | O_CREAT, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        free(shm_info);
        return NULL;
    }

    // Définition de la taille de la mémoire partagée
    if (ftruncate(shm_fd, size) == -1) {
        perror("ftruncate");
        shm_unlink(shm_name);
        close(shm_fd);
        free(shm_info);
        return NULL;
    }

    // Mapping de la mémoire partagée
    shm_info->shm_ptr = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (shm_info->shm_ptr == MAP_FAILED) {
        perror("mmap");
        shm_unlink(shm_name);
        close(shm_fd);
        free(shm_info);
        return NULL;
    }

    /* Réinitialisation proactive du segment :
       Objectif: éviter de relire des valeurs résiduelles si un précédent
       processus s'est terminé brutalement sans cdsm_cleanup.
       Le vrai contenu cohérent sera ensuite reçu (snapshot) si d'autres
       noeuds existent; sinon, on part d'un état propre vide. */
    memset(shm_info->shm_ptr, 0, size);

    // Fermeture du descripteur de fichier
    close(shm_fd);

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
    shm_info->shm_epoch = 1ULL; // epoch initiale
    shm_info->initial_populate_done = 0;
    shm_info->shm_initialized = 0;
    shm_info->first_scan_done = 0;
    if (pthread_mutex_init(&shm_info->lock, NULL) != 0) {
        perror("pthread_mutex_init");
        sem_unlink(sem_name);
        munmap(shm_info->shm_ptr, size);
        shm_unlink(shm_name);
        free(shm_info);
        return NULL;
    }

    // Création du sémaphore
    shm_info->shm_sem = sem_open(sem_name, O_RDWR | O_CREAT, 0666, 1);
    if (shm_info->shm_sem == SEM_FAILED) {
        perror("sem_open");
        munmap(shm_info->shm_ptr, size);
        shm_unlink(shm_name);
        free(shm_info);
        return NULL;
    }

    // Démarrage des threads (diffusion, réception, scan IPs)
    pthread_create(&shm_info->token_thread, NULL, token_listener_thread, shm_info); // listener jeton (port+2)
    extern void* cdsm_handshake_listener_thread(void*);
    pthread_create(&shm_info->handshake_thread, NULL, cdsm_handshake_listener_thread, shm_info); // listener handshake (port+1)
    pthread_create(&shm_info->shm_thread, NULL, update_dsm, shm_info);
    pthread_create(&shm_info->shm_thread2, NULL, update_shm, shm_info); 
    pthread_create(&shm_info->shm_thread3, NULL, update_ips, shm_info);

    /* (comparateur ip déjà défini dans scanlan.c pour qsort; ici on suppose tri déjà cohérent) */

    /* Scan initial synchronisé (accélère la prise de décision d'initialisation).
       On exécute une passe de scan ici pour peupler immédiatement open_ips / count
       sans attendre le premier cycle du thread périodique. */
    extern char** generate_ips(const char *net_cidr, int port, int* out_count);
    if (cidr && port > 0) {
        int initial_count = 0;
        char **initial_ips = generate_ips(cidr, port, &initial_count);
        if (initial_ips) {
            CDSM_GLOBALS_WRLOCK();
            /* Remplacer proprement open_ips existant */
            if (open_ips) {
                for (int i=0;i<count;i++) free(open_ips[i]);
                free(open_ips);
            }
            open_ips = initial_ips;
            count = initial_count;
            if (count > 1) qsort(open_ips, count, sizeof(char*), cmp_ip_ptr);
            CDSM_GLOBALS_WRUNLOCK();
            pthread_mutex_lock(&shm_info->lock);
            if (!shm_info->first_scan_done) shm_info->first_scan_done = 1;
            pthread_mutex_unlock(&shm_info->lock);
            snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Scan initial effectué (%d hôtes détectés).\n", count);
	    Log(LOG_INFO,buff);
        } else {
            snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Scan initial impossible (generate_ips a retourné NULL).\n");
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
    while (1) {
        int initialized, first_scan_local;
        pthread_mutex_lock(&shm_info->lock);
        initialized = shm_info->shm_initialized;
        first_scan_local = shm_info->first_scan_done;
        pthread_mutex_unlock(&shm_info->lock);
        if (initialized) break;
        if (cdsm_global_stop) break;

        CDSM_GLOBALS_RDLOCK();
        int local_count = count;
        CDSM_GLOBALS_RDUNLOCK();

        if (local_count <= 1 && first_scan_local) break;
        /* Vérifier si nous sommes l'IP minimale (détenteur initial potentiel du jeton) */
        char *local = find_local_ip_in_network_cidr(cidr);
        int is_min = 0;
        CDSM_GLOBALS_RDLOCK();
        if (local && open_ips && count > 0) {
            const char *min_ip = open_ips[0];
            for (int i=1;i<count;i++) if (strcmp(open_ips[i], min_ip) < 0) min_ip = open_ips[i];
            if (min_ip && strcmp(local, min_ip)==0) is_min = 1;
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
    if (shm_info->shm_initialized){
        snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Initialisation SHM confirmée (epoch=%llu).\n", (unsigned long long)cdsm_get_epoch());
	Log(LOG_INFO,buff);
    }
    else{
        snprintf(buff,sizeof(buff),"[libcdsm.c][cdsm_init] Attente de première mutation locale ou snapshot distant (shm_initialized=0, epoch=%llu).\n", (unsigned long long)cdsm_get_epoch());
	Log(LOG_INFO,buff);
    }
    return shm_info;
}

// Fonction pour arrêter le thread et nettoyer les ressources
void cdsm_cleanup(cdsm_shm_info_t* shm_info) {
    char shm_name[BUFLEN1];
    char sem_name[BUFLEN1];
    snprintf(shm_name,sizeof(shm_name),"/cdsm_shm_%s",token);
    snprintf(sem_name,sizeof(sem_name),"/cdsm_sem_%s",token);

    if (shm_info) {
    cdsm_global_stop = 1;
    pthread_mutex_lock(&shm_info->lock);
        shm_info->stop_thread = 1; // Signaler l'arrêt des threads
        pthread_mutex_unlock(&shm_info->lock);

        shm_info->stop_thread = 1; // Signaler l'arrêt du thread
        /* Fermeture directe du listener pour réveiller select */
        if (shm_info->listener_fd > 0) {
            close(shm_info->listener_fd);
            shm_info->listener_fd = -1;
        }
    pthread_join(shm_info->shm_thread, NULL);  // Attendre la fin du thread 1
    pthread_join(shm_info->shm_thread2, NULL); // Attendre la fin du thread 2 
    pthread_join(shm_info->shm_thread3, NULL); // Attendre la fin du thread 3
    pthread_join(shm_info->token_thread, NULL); // Attendre fin listener jeton
    pthread_join(shm_info->handshake_thread, NULL); // Attendre fin listener handshake

        // Nettoyage des ressources
        cdsm_free_ip_infos();
    sem_close(shm_info->shm_sem);
    pthread_mutex_destroy(&shm_info->lock);
        sem_unlink(sem_name);
        munmap(shm_info->shm_ptr, shm_info->shm_size);
        shm_unlink(shm_name);
        if (shm_info->pending_init) {
            for (int i=0;i<shm_info->pending_init_count;i++) free(shm_info->pending_init[i]);
            free(shm_info->pending_init);
        }
        free(shm_info); // Libérer le tableau des ips du cluster
        }
    if (open_ips){
       CDSM_GLOBALS_WRLOCK();
       for (int i = 0; i < count; ++i) free(open_ips[i]);
       free(open_ips);
       open_ips = NULL;
       count = 0;
       CDSM_GLOBALS_WRUNLOCK();
       }
    pthread_rwlock_destroy(&cdsm_globals_rwlock);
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

