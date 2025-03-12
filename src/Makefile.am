
lib_LTLIBRARIES = libcdsm.la
libcdsm_la_SOURCES = scanlan.c logs.c
libcdsm_la_LDFLAGS = -version-info 1:0:0

AM_CPPFLAGS = -I../../include

bin_PROGRAMS = sample
sample_SOURCES = sample.c
sample_LDADD = libcdsm.la
