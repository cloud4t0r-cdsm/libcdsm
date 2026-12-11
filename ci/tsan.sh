#!/bin/sh
# ci/tsan.sh — build + tests unitaires sous ThreadSanitizer.
#
# Oracle : toute course sur un flag/donnee partagee est fatale
# (halt_on_error=1). Les tests qui passent sous ASan mais revelent des
# lectures non verrouillees deviennent des FAIL sous TSan.
#
# Runtime : clang embarque son propre runtime TSan ; gcc, sur Fedora, exige
# le paquet libtsan (le lien echoue sinon). Le script choisit clang s'il
# fonctionne, puis gcc en repli, et echoue avec un message explicite.
#
# Variables : CDSM_TSAN_BUILD (defaut build-tsan), JOBS (defaut 4).
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [ ! -f configure ]; then
    echo "configure absent : regeneration autotools..."
    ./autoregenere.sh
fi

# Verifie que le runtime TSan se lie (pas seulement que le compilateur existe).
tsan_works() {
    cc="$1"
    src=$(mktemp "${TMPDIR:-/tmp}/cdsm-tsan-probe.XXXXXX")
    bin=$(mktemp "${TMPDIR:-/tmp}/cdsm-tsan-bin.XXXXXX")
    rm -f "$bin"
    printf 'int main(void){return 0;}\n' > "$src"
    # -x c : mktemp sans extension ferait de la source une entree du linker.
    if "$cc" -x c -fsanitize=thread -g -o "$bin" "$src" >/dev/null 2>&1 && [ -x "$bin" ]; then
        rm -f "$src" "$bin"
        return 0
    fi
    rm -f "$src" "$bin"
    return 1
}

CC_TSAN=""
if command -v clang >/dev/null 2>&1 && tsan_works clang; then
    CC_TSAN="clang"
elif command -v gcc >/dev/null 2>&1 && tsan_works gcc; then
    CC_TSAN="gcc"
else
    echo "TSan indisponible : ni clang ni gcc ne parviennent a lier -fsanitize=thread." >&2
    echo "Sur Fedora, installer le paquet libtsan (runtime GCC) ou clang." >&2
    exit 1
fi
echo "compilateur TSan : $CC_TSAN"

BUILD="${CDSM_TSAN_BUILD:-$ROOT/build-tsan}"
if [ ! -f "$BUILD/Makefile" ]; then
    mkdir -p "$BUILD"
    ( cd "$BUILD" && ../configure \
        CC="$CC_TSAN" \
        CFLAGS="-fsanitize=thread -g -O1" \
        LDFLAGS="-fsanitize=thread" )
fi

make -C "$BUILD" -j"${JOBS:-4}"
TSAN_OPTIONS="halt_on_error=1:abort_on_error=1:detect_leaks=0" \
    make -C "$BUILD" check -j1
