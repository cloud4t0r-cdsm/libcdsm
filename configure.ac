#                                               -*- Autoconf -*-
# Process this file with autoconf to produce a configure script.

AC_PREREQ([2.69])
AC_INIT([libcdsm], [1.0.0], [superbezo@gmail.com])
AM_INIT_AUTOMAKE([foreign -Wall -Werror])

AC_CONFIG_SRCDIR([src/scanlan.c])
AC_CONFIG_HEADERS([config.h])
AC_CONFIG_MACRO_DIRS([m4])

# Checks for programs.
AC_PROG_CC
AM_PROG_CC_C_O
AM_PROG_AR
LT_INIT

# Compiler warnings and hardening
AX_CHECK_COMPILE_FLAG([-Wall], [CFLAGS="$CFLAGS -Wall"])
AX_CHECK_COMPILE_FLAG([-Wextra], [CFLAGS="$CFLAGS -Wextra"])
AX_CHECK_COMPILE_FLAG([-Werror], [CFLAGS="$CFLAGS -Werror"])
AX_CHECK_COMPILE_FLAG([-fstack-protector-strong], [CFLAGS="$CFLAGS -fstack-protector-strong"])
AX_CHECK_COMPILE_FLAG([-D_FORTIFY_SOURCE=2], [CFLAGS="$CFLAGS -D_FORTIFY_SOURCE=2"])
AX_CHECK_COMPILE_FLAG([-fPIE], [CFLAGS="$CFLAGS -fPIE"])
AX_CHECK_LINK_FLAG([-pie], [LDFLAGS="$LDFLAGS -pie"])

# pkg-config
PKG_PROG_PKG_CONFIG([0.28])

# Checks for libraries.
LT_INIT

# Checks for header files.
AC_CHECK_HEADERS([arpa/inet.h netinet/in.h sys/socket.h unistd.h])

# Checks for typedefs, structures, and compiler characteristics.

# Checks for library functions.
AC_FUNC_MALLOC
AC_CHECK_FUNCS([socket localtime_r])

AC_CHECK_LIB([crypto], [EVP_CIPHER_CTX_new], [have_crypto=yes], [have_crypto=no])
AC_CHECK_LIB([z], [compress], [have_zlib=yes], [have_zlib=no])
AC_SEARCH_LIBS([pthread_create], [pthread], [], [AC_MSG_ERROR([pthread library not found])])
AC_SEARCH_LIBS([shm_open], [rt], [], [AC_MSG_ERROR([rt library not found for shm_open])])

if test "$have_crypto" = "yes" && test "$have_zlib" = "yes"; then
    SSL_LIBS="-lcrypto"
    ZLIB_LIBS="-lz"
    LIBS="$SSL_LIBS $ZLIB_LIBS $LIBS"
    AC_DEFINE([HAVE_OPENSSL], [1], [OpenSSL is available])
    AC_DEFINE([HAVE_ZLIB], [1], [zlib is available])
else
    AC_MSG_ERROR([OpenSSL and/or zlib not found])
fi

# Proto v6 : handshake ECDHE-PSK (X25519). Proto v7 : Argon2id.
AC_MSG_CHECKING([for X25519 support in OpenSSL])
AC_COMPILE_IFELSE(
    [AC_LANG_PROGRAM([[#include <openssl/evp.h>]],
                     [[EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, NULL, 0);
                       (void)k;]])],
    [AC_MSG_RESULT([yes])],
    [AC_MSG_ERROR([OpenSSL >= 1.1.1 with X25519 support is required])])

# Argon2id (protocole v7) est fourni par le provider par defaut depuis
# OpenSSL 3.2. Verification a l'execution : le fetch peut echouer meme si
# les symboles existent (provider absent/desactive).
AC_MSG_CHECKING([for Argon2id support in OpenSSL])
AC_RUN_IFELSE(
    [AC_LANG_PROGRAM([[#include <openssl/kdf.h>]],
                     [[EVP_KDF *k = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
                       int ok = (k != NULL);
                       EVP_KDF_free(k);
                       return ok ? 0 : 1;]])],
    [AC_MSG_RESULT([yes])],
    [AC_MSG_ERROR([OpenSSL >= 3.2 with the Argon2id KDF is required])],
    [AC_MSG_ERROR([cannot check Argon2id support when cross-compiling])])

# pkg-config file
AC_CONFIG_FILES([Makefile src/Makefile tests/Makefile tests/unit/Makefile tests/netns/Makefile libcdsm.pc])

AC_OUTPUT
