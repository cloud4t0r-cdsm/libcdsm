# Tests unitaires libcdsm
#
#   make            compile et execute tous les tests
#   make test       idem
#   make asan       rejoue sous AddressSanitizer + UBSan
#   make clean
#
# Les tests unitaires ne sont pas encore prices en charge par le build
# autotools (pas de cible TESTS dans src/Makefile.am). Voir SESSION_CONTEXT.md.

CC      ?= gcc
CFLAGS  ?= -O1 -g -Wall -Wextra
LIBDIR  ?= ../../build/src/.libs
LIBS    ?= -lcdsm -lz -lpthread
RPATH   := -Wl,-rpath,$(abspath $(LIBDIR))

TESTS := test_protocol

.PHONY: all test asan torn-bench clean

all: test

# test_protocol teste src/protocol.c isolement : il n'a pas besoin de la lib.
test: test_protocol
	@./test_protocol

test_protocol: test_protocol.c ../../src/protocol.c ../../include/cdsm_proto.h
	$(CC) $(CFLAGS) -I../../include -o $@ test_protocol.c ../../src/protocol.c -lz

torn_bench: torn_bench.c
	$(CC) $(CFLAGS) -o $@ torn_bench.c -lz -lpthread

# Calibrage de la fenetre de lecture dechiree : combien de lectures non
# verrouillees observent un motif melange quand l'ecriture est continue ?
torn-bench: torn_bench
	@echo "--- fenetre de dechirure (attendu : taux eleve) ---"
	@./torn_bench 4 200

asan: $(TESTS)
	@for t in $(TESTS); do \
	  echo "--- $$t sous ASan+UBSan ---"; \
	  $(CC) -g -O1 -fsanitize=address,undefined -Wall -Wextra \
	        -I../../include -o $$t.asan $$t.c ../../src/protocol.c -lz || exit 1; \
	  ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1 ./$$t.asan || exit 1; \
	done

clean:
	rm -f test_protocol test_protocol.asan torn_bench
