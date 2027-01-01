# Tests unitaires libcdsm

AM_CFLAGS = -O1 -g -Wall -Wextra
AM_CPPFLAGS = -I$(top_srcdir)/include

check_PROGRAMS = test_protocol torn_bench test_peers_race test_init_args \
	test_token_listener test_init_fail_threads test_scan_local \
	test_peers_scan test_cleanup_global test_token_liveness \
	test_handshake_ratelimit test_handshake_slow test_keys test_sessions \
	test_compress test_connect test_delta test_delta_send test_delta_frag \
	test_refresh_shm test_refresh_frag

# Sans TESTS, 'make check' se contente de compiler les check_PROGRAMS sans les
# lancer. test_protocol retourne 0 si tout passe, 1 sinon : c'est le critere
# de reussite de automake. torn_bench reste un benchmark, non lance par check.
# test_peers_race est l'oracle de la course table/re-election : il passe
# silencieusement sans ASan mais devient fatal sous -fsanitize=address.
# test_init_args / test_token_listener / test_init_fail_threads sont les
# oracles de la validation des arguments, du timeout du listener jeton et du
# nettoyage err_init. test_scan_local couvre find_local_ip_in_network_cidr
# (inet_ntop au lieu d'inet_ntoa, appels concurrents) ; test_peers_scan le
# garde-fou « scan vide » (R-6) ; test_cleanup_global la remise a NULL de
# l'instance globale (R-1) ; test_token_liveness la re-election pendant
# l'attente du jeton (R-3) ; test_handshake_ratelimit le quota par IP source
# du handshake de decouverte (D-13, limite de debit) ; test_handshake_slow la
# deadline absolue et le service concurrent d'un client lent (HS-1) ;
# test_compress couvre compress/encrypt/decrypt_uncompress (arguments, tag
# altere, AAD, bornes) ; test_connect couvre establish_connection (succes
# loopback, IP invalide, port ferme, bind source du harnais, timeout) ;
# test_delta couvre le payload interne proto v8 (plein/delta, rejets) ;
# test_delta_send couvre l'emission (broadcast_shm_to_cluster) : plein, delta,
# repli apres echec/plafond/mode merge ; test_refresh_shm couvre le thread de
# reception update_shm (plein, delta, rejets structurels/D-14, sessions,
# merge, arret).
TESTS = test_protocol test_peers_race test_init_args test_token_listener \
	test_init_fail_threads test_scan_local test_peers_scan \
	test_cleanup_global test_token_liveness test_handshake_ratelimit \
	test_handshake_slow test_keys test_sessions test_compress test_connect \
	test_delta test_delta_send test_delta_frag test_refresh_shm test_refresh_frag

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
# -rdynamic : le test interpose pthread_create() (et close()) pour forcer
# l'echec de cdsm_init sans dependre de RLIMIT_NPROC, non applique sous root
# dans le conteneur CI. Sans export des symboles de l'executable, la
# bibliotheque lierait ceux de libc.
test_init_fail_threads_LDFLAGS = -rdynamic
test_init_fail_threads_LDADD = $(top_builddir)/src/libcdsm.la -lz -lpthread

test_scan_local_SOURCES = test_scan_local.c
test_scan_local_CPPFLAGS = -I$(top_srcdir)/include
# -rdynamic : le test interpose inet_ntoa() pour rendre la course observable ;
# sans export des symboles de l'exécutable, la bibliothèque lierait celui de libc.
test_scan_local_LDFLAGS = -rdynamic
test_scan_local_LDADD = $(top_builddir)/src/libcdsm.la -lz -lpthread

test_peers_scan_SOURCES = test_peers_scan.c
test_peers_scan_CPPFLAGS = -I$(top_srcdir)/include
test_peers_scan_LDADD = $(top_builddir)/src/libcdsm.la -lz -lpthread

test_cleanup_global_SOURCES = test_cleanup_global.c
test_cleanup_global_CPPFLAGS = -I$(top_srcdir)/include
test_cleanup_global_LDADD = $(top_builddir)/src/libcdsm.la -lz -lpthread

test_token_liveness_SOURCES = test_token_liveness.c
test_token_liveness_CPPFLAGS = -I$(top_srcdir)/include
test_token_liveness_LDADD = $(top_builddir)/src/libcdsm.la -lz -lpthread

test_handshake_ratelimit_SOURCES = test_handshake_ratelimit.c
test_handshake_ratelimit_CPPFLAGS = -I$(top_srcdir)/include
test_handshake_ratelimit_LDADD = $(top_builddir)/src/libcdsm.la -lz -lpthread

test_handshake_slow_SOURCES = test_handshake_slow.c
test_handshake_slow_CPPFLAGS = -I$(top_srcdir)/include
test_handshake_slow_LDADD = $(top_builddir)/src/libcdsm.la -lz -lpthread

test_keys_SOURCES = test_keys.c
test_keys_CPPFLAGS = -I$(top_srcdir)/include
test_keys_LDADD = $(top_builddir)/src/libcdsm.la -lz -lpthread

test_sessions_SOURCES = test_sessions.c
test_sessions_CPPFLAGS = -I$(top_srcdir)/include
test_sessions_LDADD = $(top_builddir)/src/libcdsm.la -lz -lpthread

test_compress_SOURCES = test_compress.c
test_compress_CPPFLAGS = -I$(top_srcdir)/include
test_compress_LDADD = $(top_builddir)/src/libcdsm.la -lz

test_connect_SOURCES = test_connect.c
test_connect_CPPFLAGS = -I$(top_srcdir)/include
test_connect_LDADD = $(top_builddir)/src/libcdsm.la -lz

test_delta_SOURCES = test_delta.c
test_delta_CPPFLAGS = -I$(top_srcdir)/include
test_delta_LDADD = $(top_builddir)/src/libcdsm.la -lz

test_delta_send_SOURCES = test_delta_send.c
test_delta_send_CPPFLAGS = -I$(top_srcdir)/include
test_delta_send_LDADD = $(top_builddir)/src/libcdsm.la -lz -lpthread

test_delta_frag_SOURCES = test_delta_frag.c
test_delta_frag_CPPFLAGS = -I$(top_srcdir)/include
test_delta_frag_LDADD = $(top_builddir)/src/libcdsm.la -lz -lpthread

test_refresh_shm_SOURCES = test_refresh_shm.c
test_refresh_shm_CPPFLAGS = -I$(top_srcdir)/include
test_refresh_shm_LDADD = $(top_builddir)/src/libcdsm.la -lz -lpthread

test_refresh_frag_SOURCES = test_refresh_frag.c
test_refresh_frag_CPPFLAGS = -I$(top_srcdir)/include
test_refresh_frag_LDADD = $(top_builddir)/src/libcdsm.la -lz -lpthread

torn_bench_SOURCES = torn_bench.c
torn_bench_LDADD = -lz -lpthread