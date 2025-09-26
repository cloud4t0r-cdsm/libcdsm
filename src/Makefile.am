
lib_LTLIBRARIES = libcdsm.la
libcdsm_la_SOURCES = scanlan.c logs.c compress_mem.c uncompress_mem.c connect.c jetons.c refresh_dsm.c refresh_shm.c protocol.c libcdsm.c handshake.c cdsm_crypto.c
libcdsm_la_LDFLAGS = -version-info 1:0:0
libcdsm_la_LIBADD = -lssl -lcrypto -lz


AM_CPPFLAGS = -I../../include

bin_PROGRAMS = sample
sample_SOURCES = sample.c
sample_LDADD = libcdsm.la
