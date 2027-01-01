
lib_LTLIBRARIES = libcdsm.la
libcdsm_la_SOURCES = scanlan.c logs.c compress_mem.c uncompress_mem.c connect.c jetons.c refresh_dsm.c refresh_shm.c protocol.c libcdsm.c handshake.c cdsm_crypto.c peers.c sessions.c cdsm_delta.c
libcdsm_la_LDFLAGS = -version-info 1:0:0
libcdsm_la_LIBADD = -lssl -lcrypto -lz -lpthread -lrt


AM_CPPFLAGS = -I../../include

# sample : demonstration d'usage, pas d'interet a etre installe dans $(bindir)
noinst_PROGRAMS = sample
bin_PROGRAMS = cdsm_view cdsm_node
sample_SOURCES = sample.c
sample_CFLAGS = -fPIE
sample_LDADD = libcdsm.la

cdsm_view_SOURCES = cdsm_view.c
cdsm_view_CFLAGS = -fPIE
cdsm_view_LDADD = libcdsm.la

cdsm_node_SOURCES = cdsm_node.c
cdsm_node_CFLAGS = -fPIE
cdsm_node_LDADD = libcdsm.la

noinst_HEADERS = cdsm_test_shared.h ../../include/cdsm_delta.h ../../include/cdsm_send.h

# Headers publics installés dans $(includedir)/cdsm/
cdsmincludedir = $(includedir)/cdsm
cdsminclude_HEADERS = \
	../../include/libcdsm.h \
	../../include/cdsm_shm.h \
	../../include/cdsm_crypto.h \
	../../include/cdsm_peers.h \
	../../include/cdsm_proto.h \
	../../include/cdsm_common.h \
	../../include/cdsm_version.h
