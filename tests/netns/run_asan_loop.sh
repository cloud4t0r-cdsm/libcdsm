#!/bin/bash
# run_asan_loop.sh — boucle ASan+UBSan sur S1+S3 (S3.1 incluse).
#
# Usage : ./run_asan_loop.sh [iterations] [repertoire-de-sortie]
#
# Compile le lab avec ASan+UBSan, puis rejoue S1+S3 en boucle. Chaque run
# garde son workdir et ses rapports ASan (`asan.<pid>`). Sortie :
#   0 = aucune erreur sanitizer, 2 = rapport trouvé, 1 = échec de build/usage.
#
# Variables :
#   ASAN_LAB_BIN  binaire de lab déjà compilé (ex. révision ancienne)
#   CDSM_BUILD    répertoire de build out-of-tree (défaut: <racine>/build)
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
BUILD="${CDSM_BUILD:-$ROOT/build}"
N="${1:-20}"
OUT="${2:-/tmp/cdsm-asan-loop.$$}"
LAB="${ASAN_LAB_BIN:-$OUT/cdsm_lab_asan}"

mkdir -p "$OUT" || exit 1

if [ ! -x "$LAB" ]; then
    echo "compilation du lab ASan+UBSan ($LAB)..."
    LIBSRC=""
    for f in "$ROOT"/src/*.c; do
        case "$f" in
            *sample*|*cdsm_view*|*cdsm_node*) continue ;;
        esac
        LIBSRC="$LIBSRC $f"
    done
    gcc -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined \
        -DHAVE_CONFIG_H -I"$BUILD" -I"$ROOT/include" -I"$ROOT/src" \
        -o "$LAB" "$ROOT/tests/netns/cdsm_lab.c" $LIBSRC \
        -lssl -lcrypto -lz -lpthread || exit 1
fi

if [ ! -x "$BUILD/tests/netns/run_tests.sh" ]; then
    echo "run_tests.sh absent dans $BUILD/tests/netns — lancer le build d'abord" >&2
    exit 1
fi
make -C "$BUILD/tests/netns" all-local >/dev/null 2>&1 || true
cd "$BUILD/tests/netns" || exit 1

for i in $(seq 1 "$N"); do
    d="$OUT/run$i"
    rm -rf "$d"; mkdir -p "$d"
    echo "=== run $i/$N $(date +%H:%M:%S) ==="
    ASAN_OPTIONS=abort_on_error=1:detect_leaks=0:halt_on_error=1:log_path="$d/asan" \
    UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=0 \
    CDSM_LAB_BIN="$LAB" CDSM_LAB_KEEP=1 CDSM_LAB_DIR="$d" \
        ./run_tests.sh S1 S3 >"$d/harness.log" 2>&1
    rc=$?
    echo "   rc=$rc $(grep -E 'PASS :|FAIL :' "$d/harness.log" | tr '\n' ' ')"

    report=""
    if ls "$d"/asan.* >/dev/null 2>&1; then
        report=$(ls "$d"/asan.* | head -1)
    elif grep -qE 'AddressSanitizer|heap-use-after-free|runtime error|SEGV|ABORTING' \
            "$d/harness.log" "$d"/*/node.log 2>/dev/null; then
        report=$(grep -lE 'AddressSanitizer|heap-use-after-free|runtime error|SEGV|ABORTING' \
                 "$d/harness.log" "$d"/*/node.log 2>/dev/null | head -1)
    fi
    if [ -n "$report" ]; then
        echo "*** rapport sanitizer : $report ***"
        echo "workdir conservé : $d"
        exit 2
    fi
done

echo "aucun rapport sanitizer sur $N runs (workdir : $OUT)"
exit 0
