/* cdsm_version.h — Version publique de la bibliothèque libcdsm.
 *
 * Trois versionnements coexistent (voir README, section Versionnement) :
 *   - CDSM_VERSION_*      : version de la bibliothèque (ce fichier),
 *   - CDSM_PROTO_VERSION  : version du protocole réseau (cdsm_proto.h),
 *   - -version-info        : version ABI libtool (src/Makefile.am).
 *
 * Doit rester cohérent avec la version déclarée dans configure.ac (AC_INIT).
 */
#ifndef CDSM_VERSION_H
#define CDSM_VERSION_H

#define CDSM_VERSION_MAJOR 1
#define CDSM_VERSION_MINOR 0
#define CDSM_VERSION_PATCH 1

/* Construction de la chaîne "MAJOR.MINOR.PATCH" */
#define CDSM_VERSION_STR_HELPER(x) #x
#define CDSM_VERSION_STR(x) CDSM_VERSION_STR_HELPER(x)
#define CDSM_VERSION_STRING            \
    CDSM_VERSION_STR(CDSM_VERSION_MAJOR) "." \
    CDSM_VERSION_STR(CDSM_VERSION_MINOR) "." \
    CDSM_VERSION_STR(CDSM_VERSION_PATCH)

/* Entier comparable : MAJOR*10000 + MINOR*100 + PATCH */
#define CDSM_VERSION_NUMBER \
    (CDSM_VERSION_MAJOR * 10000 + CDSM_VERSION_MINOR * 100 + CDSM_VERSION_PATCH)

#ifdef __cplusplus
extern "C" {
#endif

/* Retourne la version de la bibliothèque sous forme "MAJOR.MINOR.PATCH". */
const char *cdsm_version(void);

#ifdef __cplusplus
}
#endif

#endif /* CDSM_VERSION_H */
