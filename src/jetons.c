#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
#include "cdsm_common.h"
#include "cdsm_proto.h"
#include <time.h>
unsigned long calculate_crc32(const void *, size_t);
extern int establish_connection(connection_info_t* , const char* , int );
extern void Log(unsigned short int mode,char *message);
extern cdsm_shm_info_t* cdsm_init(const char *, const char *, int, size_t );
extern cdsm_shm_info_t* cdsm_current_instance;

// Accès global à la structure partagée pour flush init (exposé via prototypes existants)
extern char *find_local_ip_in_network_cidr(const char *);

// Variables globales
extern int has_jeton;
extern char **open_ips;
extern int count;
extern const char *cidr;
extern volatile int cdsm_global_stop;
extern char *find_local_ip_in_network_cidr(const char *);
static __thread char buff[4096]; /* buffer de Logging thread-local */
/* Tables dynamiques alignées sur open_ips (reconstruites lors des scans) */
int *cdsm_token_fail_counts = NULL; /* échecs consécutifs d'envoi du jeton */
time_t cdsm_last_token_sent = 0;
time_t cdsm_last_token_recv = 0;
int cdsm_relection_in_progress = 0;

// Enqueue d'une IP à initialiser
static int ip_already_pending(cdsm_shm_info_t *inst, const char *ip) {
    for (int i=0;i<inst->pending_init_count;i++) if (strcmp(inst->pending_init[i], ip)==0) return 1; return 0;
}
void cdsm_enqueue_pending_init(const char *ip) {
    cdsm_shm_info_t *inst = cdsm_current_instance; if (!inst || !ip) return;
    pthread_mutex_lock(&inst->lock);
    if (ip_already_pending(inst, ip)) { pthread_mutex_unlock(&inst->lock); return; }
    if (inst->pending_init_count == inst->pending_init_capacity) {
        int newcap = inst->pending_init_capacity ? inst->pending_init_capacity*2 : 4;
        char **n = realloc(inst->pending_init, newcap * sizeof(char*)); if (!n) { pthread_mutex_unlock(&inst->lock); return; }
        inst->pending_init = n; inst->pending_init_capacity = newcap;
    }
    inst->pending_init[inst->pending_init_count++] = strdup(ip);
    sprintf(buff,"[jeton.c][init-queue] Ajout %s (total=%d)\n", ip, inst->pending_init_count);
    Log(LOG_INFO,buff);
    pthread_mutex_unlock(&inst->lock);
}

void cdsm_flush_pending_init() {
    cdsm_shm_info_t *inst = cdsm_current_instance; if (!inst) return;
    pthread_mutex_lock(&inst->lock);
    if (inst->pending_init_count == 0) { pthread_mutex_unlock(&inst->lock); return; }

    CDSM_GLOBALS_RDLOCK();
    int local_has_jeton = has_jeton;
    int local_count = count;
    CDSM_GLOBALS_RDUNLOCK();

    if (!local_has_jeton || local_count <= 1) { pthread_mutex_unlock(&inst->lock); return; }
    // snapshot SHM + epoch
    sem_wait(inst->shm_sem);
    unsigned long long epoch = inst->shm_epoch;
    void *copy = malloc(inst->shm_size);
    int shm_non_vide = 0;
    if (copy) {
        memcpy(copy, inst->shm_ptr, inst->shm_size);
        for (size_t bi=0; bi < inst->shm_size; ++bi) {
            if (((unsigned char*)copy)[bi] != 0) { shm_non_vide = 1; break; }
        }
    }
    sem_post(inst->shm_sem);
    int sending_empty = (!shm_non_vide);
    int write_idx = 0;
    for (int i=0;i<inst->pending_init_count;i++) {
        const char *ip = inst->pending_init[i];
        // Ne pas initialiser soi-même
        char *local = find_local_ip_in_network_cidr(cidr); int self = (local && strcmp(local, ip)==0); if (local) free(local); if (self) { free(inst->pending_init[i]); continue; }
        connection_info_t ci; if (establish_connection(&ci, ip, port) != 0) {
            sprintf(buff, "[jeton.c][init-queue] Connexion échouée vers %s (sera retentée)\n", ip);
            Log(LOG_ERR,buff);
            inst->pending_init[write_idx++] = inst->pending_init[i];
            continue;
        }
        if (copy) {
            unsigned char key[AES_KEY_SIZE], iv[AES_BLOCK_SIZE];
            cdsm_derive_key_iv(key, iv);
            size_t cipher_len = 0;
            unsigned char *cipher = cdsm_compress_encrypt(copy, inst->shm_size, &cipher_len, key, iv);
            if (!cipher) { inst->pending_init[write_idx++] = inst->pending_init[i]; close(ci.sockfd); continue; }
            unsigned long crc = calculate_crc32(cipher, cipher_len);
            size_t header = sizeof(unsigned long long) + sizeof(uint32_t) + sizeof(uint32_t) + sizeof(uint32_t);
            size_t total = header + cipher_len;
            unsigned char *obuf = malloc(total);
            if (!obuf) { free(cipher); close(ci.sockfd); inst->pending_init[write_idx++] = inst->pending_init[i]; continue; }
            unsigned char *w = obuf;
            uint32_t orig_size32 = (uint32_t)inst->shm_size;
            uint32_t cipher_size32 = (uint32_t)cipher_len;
            memcpy(w, &epoch, sizeof(unsigned long long)); w += sizeof(unsigned long long);
            memcpy(w, &orig_size32, sizeof(uint32_t)); w += sizeof(uint32_t);
            memcpy(w, &cipher_size32, sizeof(uint32_t)); w += sizeof(uint32_t);
            memcpy(w, &crc, sizeof(uint32_t)); w += sizeof(uint32_t);
            memcpy(w, cipher, cipher_len);
            if (cdsm_send_block(ci.sockfd, obuf, total) == 0) {
                if (sending_empty){
                    sprintf(buff,"[jeton.c][init-queue] Snapshot vide envoyé à %s (epoch=%llu, chiffré=%zu, crc32=0x%08lx)\n", ip, (unsigned long long)epoch, cipher_len, (unsigned long)crc);
                    Log(LOG_INFO,buff);
		}
                else{
                    sprintf(buff,"[jeton.c][init-queue] SHM envoyée à %s (epoch=%llu, orig=%zu, chiffré=%zu, crc32=0x%08lx)\n", ip, (unsigned long long)epoch, inst->shm_size, cipher_len, (unsigned long)crc);
                    Log(LOG_INFO,buff);
		}
                free(inst->pending_init[i]);
            } else {
                perror("[init-queue] envoi");
                inst->pending_init[write_idx++] = inst->pending_init[i];
            }
            free(obuf); free(cipher);
        } else {
            inst->pending_init[write_idx++] = inst->pending_init[i];
        }
        close(ci.sockfd);
    }
    inst->pending_init_count = write_idx;
    if (copy) free(copy);
    pthread_mutex_unlock(&inst->lock);
}




static void cdsm_reset_fail_table() {
    if (cdsm_token_fail_counts) { free(cdsm_token_fail_counts); cdsm_token_fail_counts = NULL; }
    if (count > 0) {
        cdsm_token_fail_counts = calloc((size_t)count, sizeof(int));
    }
}

/* Appelé par update_ips après mise à jour open_ips (hook léger via symbole weak si besoin) */
void cdsm_notify_iplist_updated() {
    cdsm_reset_fail_table();
}

static int find_local_index() {
    /* Appelé sous CDSM_GLOBALS_RDLOCK ou WRLOCK */
    if (!open_ips || count == 0) return -1;
    char *local = find_local_ip_in_network_cidr(cidr);
    if (!local) return -1;
    for (int i=0;i<count;i++) {
        if (strcmp(open_ips[i], local)==0) { free(local); return i; }
    }
    free(local);
    return -1;
}

// Fonction pour attendre la réception du jeton
static int elect_initial_token_holder() {
    CDSM_GLOBALS_RDLOCK();
    if (!open_ips || count <= 1) {
        CDSM_GLOBALS_RDUNLOCK();
        CDSM_GLOBALS_WRLOCK();
        has_jeton = 1;
        CDSM_GLOBALS_WRUNLOCK();
        sprintf(buff,"[jeton.c] Aucun/unique noeud détecté (count=%d) -> possession immédiate du jeton\n", count);
	Log(LOG_INFO,buff);
        return 1;
    }
    char *local = find_local_ip_in_network_cidr(cidr);
    if (!local) { CDSM_GLOBALS_RDUNLOCK(); return 0; }
    const char *min_ip = open_ips[0];
    for (int i=1;i<count;i++) if (strcmp(open_ips[i], min_ip) < 0) min_ip = open_ips[i];
    int is_min = (strcmp(local, min_ip)==0);
    CDSM_GLOBALS_RDUNLOCK();

    if (is_min) {
        CDSM_GLOBALS_WRLOCK();
        if (!has_jeton) {
            has_jeton = 1;
            sprintf(buff,"[jeton.c] Élu détenteur initial (IP minimale %s)\n", local);
	    Log(LOG_INFO,buff);
        }
        CDSM_GLOBALS_WRUNLOCK();
        free(local);
        return 1;
    }
    free(local);
    return 0;
}

// Attente passive tant que le listener n'a pas attribué le jeton
static void wait_passive_for_token() {
    CDSM_GLOBALS_RDLOCK();
    int got_it = has_jeton;
    CDSM_GLOBALS_RDUNLOCK();
    if (got_it) return;
    while (!cdsm_global_stop) {
        CDSM_GLOBALS_RDLOCK();
        got_it = has_jeton;
        CDSM_GLOBALS_RDUNLOCK();
        if (got_it) break;
        usleep(50000); // 50ms
    }
}

// Thread listener permanent pour le jeton (port fixe 8081)
void* token_listener_thread(void *arg) {
    cdsm_shm_info_t *shm_info = (cdsm_shm_info_t*)arg;
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd == -1) { perror("[jeton-listener] socket"); return NULL; }
    int opt=1; setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr; memset(&addr,0,sizeof(addr));
    addr.sin_family = AF_INET; addr.sin_addr.s_addr = INADDR_ANY; addr.sin_port = htons(8081);
    if (bind(sockfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { perror("[jeton-listener] bind"); close(sockfd); return NULL; }
    if (listen(sockfd, 16) < 0) { perror("[jeton-listener] listen"); close(sockfd); return NULL; }
    shm_info->token_listener_fd = sockfd;
    sprintf(buff,"[jeton.c][listener] Écoute sur 8081 prête.\n");
    Log(LOG_INFO,buff);
    while (!cdsm_global_stop && !shm_info->stop_thread) {
        fd_set rfds; FD_ZERO(&rfds); FD_SET(sockfd, &rfds);
        struct timeval tv; tv.tv_sec = 1; tv.tv_usec = 0;
        int sel = select(sockfd+1, &rfds, NULL, NULL, &tv);
        if (sel <= 0) continue; // timeout/interruption
        struct sockaddr_in caddr; socklen_t clen=sizeof(caddr);
        int cfd = accept(sockfd, (struct sockaddr*)&caddr, &clen);
        if (cfd < 0) { if (errno==EINTR) continue; perror("[jeton-listener] accept"); continue; }
        char b;
        if (read(cfd, &b, 1) == 1 && b=='1') {
            CDSM_GLOBALS_WRLOCK();
            has_jeton = 1;
            CDSM_GLOBALS_WRUNLOCK();
            cdsm_last_token_recv = time(NULL);
            /*printf("Jeton reçu !\n");*/
        }
        close(cfd);
    }
    close(sockfd);
    shm_info->token_listener_fd = -1;
    return NULL;
}

void wait_for_jeton() {
    if (elect_initial_token_holder()) return;
    wait_passive_for_token();
}

// Fonction pour envoyer le jeton au prochain nœud de l'anneau
void release_jeton() {
    CDSM_GLOBALS_RDLOCK();
    if (!open_ips || count <= 1) {
        CDSM_GLOBALS_RDUNLOCK();
        CDSM_GLOBALS_WRLOCK();
        has_jeton = 1;
        CDSM_GLOBALS_WRUNLOCK();
        return;
    }
    int my_index = find_local_index();
    int local_count = count;
    if (my_index < 0) {
        CDSM_GLOBALS_RDUNLOCK();
	sprintf(buff, "[jeton.c] Impossible de déterminer l'index local\n"); 
        Log(LOG_INFO,buff);
	return;
    }
    if (local_count == 1) {
        CDSM_GLOBALS_RDUNLOCK();
        CDSM_GLOBALS_WRLOCK();
        has_jeton = 1;
        CDSM_GLOBALS_WRUNLOCK();
        return;
    }
    /* Copier les IPs nécessaires sous rdlock */
    char **ips_copy = malloc(local_count * sizeof(char*));
    for (int i=0; i<local_count; i++) ips_copy[i] = strdup(open_ips[i]);
    CDSM_GLOBALS_RDUNLOCK();

    int attempts = 0;
    int next = my_index;
    const int max_attempts = local_count;
    while (attempts < max_attempts) {
        next = (next + 1) % local_count;
        if (next == my_index) {
            CDSM_GLOBALS_WRLOCK();
            has_jeton = 1;
            CDSM_GLOBALS_WRUNLOCK();
            goto cleanup_release;
        }
        int sockfd = socket(AF_INET, SOCK_STREAM, 0);
        if (sockfd == -1) { perror("socket"); attempts++; continue; }
        struct sockaddr_in server_addr; memset(&server_addr,0,sizeof(server_addr));
        server_addr.sin_family = AF_INET;
        server_addr.sin_port = htons(8081);
        if (inet_pton(AF_INET, ips_copy[next], &server_addr.sin_addr) != 1) { perror("inet_pton"); close(sockfd); attempts++; continue; }
        struct timeval tv; tv.tv_sec = 1; tv.tv_usec = 0;
        setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        if (connect(sockfd, (struct sockaddr*) &server_addr, sizeof(server_addr)) == -1) {
            if (cdsm_token_fail_counts && next < local_count) cdsm_token_fail_counts[next]++;
            close(sockfd); attempts++; continue;
        }
        char buffer[1] = {'1'};
        if (send(sockfd, buffer, 1, 0) == 1) {
            CDSM_GLOBALS_WRLOCK();
            has_jeton = 0;
            CDSM_GLOBALS_WRUNLOCK();
            if (cdsm_token_fail_counts && next < local_count) cdsm_token_fail_counts[next] = 0;
            cdsm_last_token_sent = time(NULL);
            close(sockfd);
            goto cleanup_release;
        } else {
            perror("send");
            if (cdsm_token_fail_counts && next < local_count) cdsm_token_fail_counts[next]++;
            close(sockfd); attempts++; continue;
        }
    }
    /* Si on arrive ici, personne n'a pris le jeton -> on le conserve */
    CDSM_GLOBALS_WRLOCK();
    has_jeton = 1;
    CDSM_GLOBALS_WRUNLOCK();

cleanup_release:
    for (int i=0; i<local_count; i++) free(ips_copy[i]);
    free(ips_copy);
}

/* Ré-élection simple: si plus de rotation depuis trop longtemps, IP minimale reprend le jeton */
void cdsm_maybe_trigger_reelection() {
    if (cdsm_relection_in_progress) return;
    time_t now = time(NULL);
    const int TIMEOUT_ROTATION = 10;

    CDSM_GLOBALS_RDLOCK();
    int got_it = has_jeton;
    CDSM_GLOBALS_RDUNLOCK();
    if (got_it) return;

    if (cdsm_last_token_recv == 0) return;
    if ((now - cdsm_last_token_recv) > TIMEOUT_ROTATION) {
        char *local = find_local_ip_in_network_cidr(cidr);
        CDSM_GLOBALS_RDLOCK();
        int should_elect = 0;
        if (local && open_ips && count > 0) {
            const char *min_ip = open_ips[0];
            if (strcmp(local, min_ip)==0) should_elect = 1;
        }
        CDSM_GLOBALS_RDUNLOCK();

        if (should_elect) {
            cdsm_relection_in_progress = 1;
            CDSM_GLOBALS_WRLOCK();
            has_jeton = 1;
            CDSM_GLOBALS_WRUNLOCK();
            sprintf(buff, "[jeton.c] Re-election: absence de rotation depuis %lds, IP minimale %s reprend le jeton\n", (long)(now - cdsm_last_token_recv), local);
	    Log(LOG_ERR,buff);
            cdsm_relection_in_progress = 0;
        }
        if (local) free(local);
    }
}

