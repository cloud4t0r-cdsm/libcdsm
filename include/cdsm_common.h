/* cdsm_common */

/* modes d ecriture dans les logs, peuvent etre conjuges */

#define LOG_INFO   0x00000001 /* log dans le fichier de sortie des logs */
#define LOG_WARN   0x00000002 /* log dans le fichier de sortie des erreurs + mail haute priorite */
#define LOG_ERR    0x00000004 /* log dans le fichier de sortie des erreurs + mail */
#define LOG_STD    0x00000008 /* log sur la sortie standard stdout         */
#define LOG_STR    0x00000010 /* log sur la sortie standard des err stderr */

#ifdef LIBCDSM
#else
#endif
