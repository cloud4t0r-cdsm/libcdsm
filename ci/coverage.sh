#!/bin/sh
# ci/coverage.sh — couverture de lignes (gcov) de libcdsm.
#
# Mesure : tests unitaires (make check) puis, par defaut, le harnais
# d'integration loopback (sans privilege). Le lab est lie a la bibliotheque
# instrumentee ; les processus tues (SIGKILL) n'ecrivent pas leurs compteurs,
# le total obtenu est donc un plancher.
#
# Sortie : tableau par fichier + total sur stdout.
# Variables : CDSM_COV_BUILD (defaut build-cov), CDSM_COV_NETNS (defaut 1),
#             CDSM_COV_KEEP (defaut 0 : supprime le build a la fin),
#             JOBS (defaut 4).
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [ ! -f configure ]; then
    ./autoregenere.sh
fi
# Les Makefile.in ne sont pas versionnes : regenerer s'ils ne connaissent pas
# encore les tests courants (sans relancer configure ni compiler).
if ! grep -q 'test_connect' tests/unit/Makefile.in 2>/dev/null; then
    autoreconf -i
fi

BUILD="${CDSM_COV_BUILD:-$ROOT/build-cov}"
if [ ! -f "$BUILD/Makefile" ]; then
    mkdir -p "$BUILD"
    ( cd "$BUILD" && ../configure \
        CFLAGS="--coverage -O2 -g" LDFLAGS="--coverage" )
fi

make -C "$BUILD" -j"${JOBS:-4}"
make -C "$BUILD" check -j1

if [ "${CDSM_COV_NETNS:-1}" = 1 ]; then
    echo "harnais netns/loopback..."
    if ! ( cd "$BUILD/tests/netns" && \
        CDSM_LAB_MODE=loopback \
        CDSM_LAB_LIBDIR="$BUILD/src/.libs" \
        CDSM_LAB_SETTLE_MS="${CDSM_LAB_SETTLE_MS:-300}" \
        bash ./run_tests.sh > "$BUILD/coverage-netns.log" 2>&1 ); then
        echo "echec du harnais netns (voir $BUILD/coverage-netns.log)" >&2
        exit 1
    fi
    grep -E 'PASS :|FAIL :' "$BUILD/coverage-netns.log" || true
fi

if ! find "$BUILD" -name '*.gcda' | grep -q .; then
    echo "aucun fichier .gcda : la couverture n'a pas ete instrumentee." >&2
    exit 1
fi

cd "$BUILD/src"
rm -f ./*.gcov
for g in *.gcno; do
    gcov -b -o .libs "$g" >/dev/null 2>&1 || true
done

python3 "$ROOT/ci/gcov_summary.py" "$ROOT" "$BUILD/src"

if [ "${CDSM_COV_KEEP:-0}" != 1 ]; then
    rm -rf "$BUILD"
fi
