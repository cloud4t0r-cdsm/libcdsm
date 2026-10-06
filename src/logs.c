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

void Log(unsigned short int mode,char *message);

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

  snprintf(nlock,sizeof(nlock),"/tmp/libcdsmlog_%s.lck",token);
  snprintf(log_file,sizeof(log_file),"libcdsmlog_%s.log",token);
  snprintf(err_file,sizeof(err_file),"libcdsmlog_%s.err",token);

  umask(0);

   if ((fdlock = open(nlock,O_CREAT|O_RDWR,S_IRWXU|S_IRWXG|S_IRWXO)) < 0) {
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
   snprintf(buff,sizeof(buff),"[INFO][%d][%02u/%02u/%04u %02u:%02u:%02u] %s",(int)getpid(),t->tm_mday,t->tm_mon+1,1900 + t->tm_year,t->tm_hour, t->tm_min, t->tm_sec,message);

if ( mode & LOG_INFO ) {
   if ((fpi = fopen(log_file, "a")) == NULL) {
      fprintf(stderr, "**** Impossible d ouvrir le fichier log: '%s': errno[%d]\n",log_file,errno);
      perror("fprintf_log_file");
      goto theend ;
      }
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

   if ((fpe = fopen(err_file, "a")) == NULL) {
      fprintf(stderr, "**** Impossible d ouvrir le fichier err: '%s': errno[%d]\n",err_file,errno);
      perror("fprintf_err_file");
      goto theend ;
      }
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

return;
}


