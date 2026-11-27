#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include "cdsm_common.h"
#include "cdsm_crypto.h"

void Log(unsigned short int mode,char *message);

/* R-29 : désactivable pour les harnais (fuzzing/benchmarks). */
int cdsm_log_silent = 0;

/* R-16 : lockf()/fcntl sont des verrous PAR PROCESSUS : ils ne sérialisent
   pas les threads d'un même démon. Ce mutex protège l'écriture entre threads ;
   le lockf reste utile entre processus. */
static pthread_mutex_t log_mtx = PTHREAD_MUTEX_INITIALIZER;

static void log_set_cloexec(FILE *f) {   /* R-21 */
  if (!f) return;
  int fd = fileno(f);
  int flags = fcntl(fd, F_GETFD);
  if (flags >= 0) (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
}

/* R-16 : rotation minimale — un seul fichier de sauvegarde `.1`, seuil
   10 Mio. Appelée sous le mutex de threads ET le lockf inter-processus,
   donc deux écrivains ne renomment pas le même fichier en même temps. */
#define CDSM_LOG_MAX_BYTES (10u * 1024u * 1024u)
static void log_rotate_if_needed(const char *path) {
  struct stat st;
  if (stat(path, &st) != 0 || st.st_size < (off_t)CDSM_LOG_MAX_BYTES) return;
  char old[BUFLEN2 + 4];
  snprintf(old, sizeof(old), "%s.1", path);
  (void)rename(path, old);
}

void Log(unsigned short int mode, char *message)
{
  FILE *fpi=0,*fpe=0;
  int fdlock=-1 ;
  time_t timelog;
  struct tm tm_result;
  struct tm * t;
  char nlock[256];
  char buff[BUFLEN10];
  char  err_file[BUFLEN2+1];
  char  log_file[BUFLEN2+1];
  unsigned char token_hash[32];
  char token_hash_hex[65];

  if (cdsm_log_silent) return;

  pthread_mutex_lock(&log_mtx);

  /* Hash du secret etire pour les noms de fichiers (D-11 : pas le token en
     clair ; D-13 : pas de hash du token brut non plus — le nom de log etait
     un echantillon verifiable hors-ligne du token). Repli "unknown" tant que
     cdsm_init n'a pas etire le secret (logs d'erreur de validation). */
  unsigned char fixed_nonce[8] = "cdsmlog";  /* nonce fixe pour hash déterministe */
  int secret_set = 0;
  for (int i = 0; i < CDSM_SECRET_SIZE; i++) if (cdsm_secret[i]) { secret_set = 1; break; }
  if (secret_set && cdsm_hash_nonce_secret((unsigned char*)fixed_nonce, 8, cdsm_secret, CDSM_SECRET_SIZE, token_hash) == 0) {
      for (int i = 0; i < 32; i++) snprintf(token_hash_hex + i*2, 3, "%02x", token_hash[i]);
  } else {
      snprintf(token_hash_hex, sizeof(token_hash_hex), "unknown");
  }

  snprintf(nlock,sizeof(nlock),"/tmp/libcdsmlog_%s.lck",token_hash_hex);
  snprintf(log_file,sizeof(log_file),"libcdsmlog_%s.log",token_hash_hex);
  snprintf(err_file,sizeof(err_file),"libcdsmlog_%s.err",token_hash_hex);

  /* umask(0) retiré : on utilise des permissions restrictives (0600) au lieu d'ouvrir
     les permissions à tout le monde. Les fichiers sont créés avec les bons droits. */

  if ((fdlock = open(nlock,O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW,S_IRUSR|S_IWUSR)) < 0) {
      fprintf(stderr, "**** Impossible d ouvrir le fichier de verrou des logs: '%s': errno[%d]\n",
              nlock,errno);
      perror("open_nlock");
      goto theend ;
      }


/* verrouillage de l ecriture dans les logs */

   if (lockf( fdlock, F_LOCK , 0 )) {
      fprintf(stderr, "**** Impossible d obtenir le verrou des logs: '%s': errno[%d]\n",
              "lockf",errno);
      perror("lockf_fdlock");
      goto theend ;
      }

  timelog = (time_t)time(NULL);
  t = localtime_r(&timelog, &tm_result);
  if (!t) {
      /* R-16 : localtime_r peut échouer (time_t hors plage) ; ne pas
         déréférencer NULL, journaliser sans horodatage fiable. */
      memset(&tm_result, 0, sizeof(tm_result));
      t = &tm_result;
  }
   snprintf(buff,sizeof(buff),"[INFO][%d][%02u/%02u/%04u %02u:%02u:%02u] %s",(int)getpid(),t->tm_mday,t->tm_mon+1,1900 + t->tm_year,t->tm_hour, t->tm_min, t->tm_sec,message);

if ( mode & LOG_INFO ) {
   log_rotate_if_needed(log_file);
   if ((fpi = fopen(log_file, "a")) == NULL) {
      fprintf(stderr, "**** Impossible d ouvrir le fichier log: '%s': errno[%d]\n",log_file,errno);
      perror("fprintf_log_file");
      goto theend ;
      }
   log_set_cloexec(fpi);
   fprintf(fpi,"%s\n",buff);
   fflush(fpi);
   }

if (( mode & LOG_WARN )||( mode & LOG_ERR )) {
   if ( mode & LOG_ERR ){
      snprintf(buff,sizeof(buff),"[ERROR][%d][%02u/%02u/%04u %02u:%02u:%02u] %s",(int)getpid(),t->tm_mday,t->tm_mon+1,1900 + t->tm_year,t->tm_hour, t->tm_min, t->tm_sec,message);
      /*QueueMail(buff,LOG_ERR);*/
      }
   else{
      snprintf(buff,sizeof(buff),"[WARN][%d][%02u/%02u/%04u %02u:%02u:%02u] %s",(int)getpid(),t->tm_mday,t->tm_mon+1,1900 + t->tm_year,t->tm_hour, t->tm_min, t->tm_sec,message);
      /*QueueMail(buff,LOG_WARN);*/
      }

   log_rotate_if_needed(err_file);
   if ((fpe = fopen(err_file, "a")) == NULL) {
      fprintf(stderr, "**** Impossible d ouvrir le fichier err: '%s': errno[%d]\n",err_file,errno);
      perror("fprintf_err_file");
      goto theend ;
      }
   log_set_cloexec(fpe);
   fprintf(fpe,"%s\n",buff);
   fflush(fpe);
   }

if ( mode & LOG_STD ) {
   fprintf(stdout,"%s\n",buff);
   fflush(stdout);
   }

if ( mode & LOG_STR ) {
   fprintf(stderr,"%s\n",buff);
   fflush(stderr);
   }

theend:
  if (fpi) (void)fclose(fpi);
  if (fpe) (void)fclose(fpe);
  if ( fdlock >=0 ) close (fdlock);
  pthread_mutex_unlock(&log_mtx);

return;
}


