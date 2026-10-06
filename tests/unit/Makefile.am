# Tests unitaires libcdsm

AM_CFLAGS = -O1 -g -Wall -Wextra
AM_CPPFLAGS = -I$(top_srcdir)/include

check_PROGRAMS = test_protocol torn_bench

test_protocol_SOURCES = test_protocol.c
test_protocol_CPPFLAGS = -I$(top_srcdir)/include
test_protocol_LDADD = $(top_builddir)/src/libcdsm.la -lz

torn_bench_SOURCES = torn_bench.c
torn_bench_LDADD = -lz -lpthread