#!/bin/sh
# ci/asan.sh — build + tests unitaires sous ASan/UBSan.
#
# Oracle : les courses memoire et les lectures hors bornes/deviennent fatales
# (abort_on_error=1). C'est le meme harnais que tests/netns/run_asan_loop.sh,
# mais ici on ne rejoue que la suite unitaire (la CI netns a son propre job).
#
# Le build se fait dans build-asan/ (un niveau sous la racine : les Makefiles
# utilisent -I../../include, donc un build hors arbre plus profond casserait
# la resolution des en-tetes).
#
# Variables : CDSM_ASAN_BUILD (defaut build-asan), JOBS (defaut 4).
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [ ! -f configure ]; then
    echo "configure absent : regeneration autotools..."
    ./autoregenere.sh
fi

BUILD="${CDSM_ASAN_BUILD:-$ROOT/build-asan}"
if [ ! -f "$BUILD/Makefile" ]; then
    mkdir -p "$BUILD"
    ( cd "$BUILD" && ../configure \
        CFLAGS="-fsanitize=address,undefined -g -O1 -fno-omit-frame-pointer" \
        LDFLAGS="-fsanitize=address,undefined" )
fi

make -C "$BUILD" -j"${JOBS:-4}"
ASAN_OPTIONS="detect_leaks=0:abort_on_error=1" make -C "$BUILD" check -j1
