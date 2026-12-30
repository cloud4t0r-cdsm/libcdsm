#!/bin/sh
# ci/fuzz.sh — fuzzing borne du parseur de trame (libFuzzer + ASan/UBSan).
#
# Construit tests/fuzz/fuzz_frame.c hors arbre dans /tmp et lance libFuzzer
# pendant FUZZ_SECONDS (defaut 120). Sans crash, libFuzzer sort en 0 a
# l'expiration du temps ; un crash (UBSan/ASan/assert) le fait echouer.
# Prevu pour le pipeline planifie (nocturne), pas pour main/MR.
#
# Variables : FUZZ_SECONDS (defaut 120), FUZZ_CC (defaut clang).
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

CC_FUZZ="${FUZZ_CC:-clang}"
if ! command -v "$CC_FUZZ" >/dev/null 2>&1; then
    echo "Fuzzing indisponible : $CC_FUZZ absent." >&2
    exit 1
fi

WORK="${TMPDIR:-/tmp}/cdsm-fuzz-$$"
mkdir -p "$WORK/corpus"
trap 'rm -rf "$WORK"' EXIT INT TERM
BIN="$WORK/fuzz_frame"

LIBSRC=""
for f in "$ROOT"/src/*.c; do
    case "$f" in
        *sample*|*cdsm_view*|*cdsm_node*) continue ;;
    esac
    LIBSRC="$LIBSRC $f"
done

echo "compilation fuzz_frame ($CC_FUZZ)..."
# shellcheck disable=SC2086
"$CC_FUZZ" -g -O1 -fsanitize=fuzzer,address,undefined \
    -DFUZZ_USE_LIBFUZZER -Iinclude \
    tests/fuzz/fuzz_frame.c $LIBSRC \
    -lcrypto -lz -lpthread -o "$BIN"

echo "fuzzing ${FUZZ_SECONDS:-120}s..."
"$BIN" -max_len=65536 -timeout=5 -max_total_time="${FUZZ_SECONDS:-120}" \
    "$WORK/corpus"
echo "fuzz: OK (aucun crash)"
