# Tests unitaires libcdsm

AM_CFLAGS = -O1 -g -Wall -Wextra
AM_CPPFLAGS = -I$(top_srcdir)/include

check_PROGRAMS = test_protocol torn_bench test_peers_race test_init_args \
	test_token_listener test_init_fail_threads

# Sans TESTS, 'make check' se contente de compiler les check_PROGRAMS sans les
# lancer. test_protocol retourne 0 si tout passe, 1 sinon : c'est le critere
# de reussite de automake. torn_bench reste un benchmark, non lance par check.
# test_peers_race est l'oracle de la course table/re-election : il passe
# silencieusement sans ASan mais devient fatal sous -fsanitize=address.
# test_init_args / test_token_listener / test_init_fail_threads sont les
# oracles de la validation des arguments, du timeout du listener jeton et du
# nettoyage err_init.
TESTS = test_protocol test_peers_race test_init_args test_token_listener \
	test_init_fail_threads

test_protocol_SOURCES = test_protocol.c
test_protocol_CPPFLAGS = -I$(top_srcdir)/include
test_protocol_LDADD = $(top_builddir)/src/libcdsm.la -lz

test_peers_race_SOURCES = test_peers_race.c
test_peers_race_CPPFLAGS = -I$(top_srcdir)/include
test_peers_race_LDADD = $(top_builddir)/src/libcdsm.la -lz -lpthread

test_init_args_SOURCES = test_init_args.c
test_init_args_CPPFLAGS = -I$(top_srcdir)/include
test_init_args_LDADD = $(top_builddir)/src/libcdsm.la -lz

test_token_listener_SOURCES = test_token_listener.c
test_token_listener_CPPFLAGS = -I$(top_srcdir)/include
test_token_listener_LDADD = $(top_builddir)/src/libcdsm.la -lz -lpthread

test_init_fail_threads_SOURCES = test_init_fail_threads.c
test_init_fail_threads_CPPFLAGS = -I$(top_srcdir)/include
test_init_fail_threads_LDADD = $(top_builddir)/src/libcdsm.la -lz -lpthread

torn_bench_SOURCES = torn_bench.c
torn_bench_LDADD = -lz -lpthread