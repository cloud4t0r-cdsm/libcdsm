/* funcs prototypes */
#ifdef LIBCDSM
char **generate_ips(const char *, int, int*);
#else
extern char **generate_ips(const char *, int, int*);
#endif
