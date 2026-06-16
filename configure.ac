#                                               -*- Autoconf -*-
# Process this file with autoconf to produce a configure script.

AC_PREREQ([2.72])
AC_INIT([libcdsm], [1.0.0], [superbezo@gmail.com])
AM_INIT_AUTOMAKE([foreign])

AC_CONFIG_SRCDIR([src/scanlan.c])
AC_CONFIG_HEADERS([config.h])
AC_CONFIG_MACRO_DIRS([m4])

# Checks for programs.
AC_PROG_CC
#
# Checks for libraries.
LT_INIT

# Checks for header files.
AC_CHECK_HEADERS([arpa/inet.h netinet/in.h sys/socket.h unistd.h])

# Checks for typedefs, structures, and compiler characteristics.

# Checks for library functions.
AC_FUNC_MALLOC
AC_CHECK_FUNCS([socket])

AC_CHECK_LIB([crypto], [EVP_CIPHER_CTX_new], [have_crypto=yes], [have_crypto=no])
AC_CHECK_LIB([z], [compress], [have_zlib=yes], [have_zlib=no])

if test "$have_crypto" = "yes" && test "$have_zlib" = "yes"; then
    SSL_LIBS="-lcrypto"
    ZLIB_LIBS="-lz"
    LIBS="$SSL_LIBS $ZLIB_LIBS $LIBS"
    AC_DEFINE([HAVE_OPENSSL], [1], [OpenSSL is available])
    AC_DEFINE([HAVE_ZLIB], [1], [zlib is available])
else
    AC_MSG_ERROR([OpenSSL and/or zlib not found])
fi

AC_CONFIG_FILES([Makefile src/Makefile])
AC_OUTPUT
