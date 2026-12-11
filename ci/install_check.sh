#!/bin/sh
# ci/install_check.sh — exercice `make install` + pkg-config.
#
# Couvre d'un coup :
#   - libcdsm.pc (prefix, Version, Cflags avec les DEUX -I, Libs completes) ;
#   - l'emplacement des en-tetes installes (include/cdsm/) ;
#   - les deux formes d'inclusion (<libcdsm.h> et <cdsm/libcdsm.h>) ;
#   - le lien effectif via $(pkg-config --cflags --libs libcdsm), puis
#     l'execution du binaire (LD_LIBRARY_PATH sur la racine de staging).
#
# Variable : CDSM_BUILD (defaut build), JOBS (defaut 4).
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [ ! -f configure ]; then
    echo "configure absent : regeneration autotools..."
    ./autoregenere.sh
fi

BUILD="${CDSM_BUILD:-$ROOT/build}"
if [ ! -f "$BUILD/Makefile" ]; then
    mkdir -p "$BUILD"
    ( cd "$BUILD" && ../configure )
fi

make -C "$BUILD" -j"${JOBS:-4}"

DEST=$(mktemp -d "${TMPDIR:-/tmp}/cdsm-install.XXXXXX")
trap 'rm -rf "$DEST"' EXIT

make -C "$BUILD" install DESTDIR="$DEST"
test -f "$DEST/usr/local/lib/pkgconfig/libcdsm.pc" || {
    echo "libcdsm.pc non installe" >&2; exit 1; }
test -f "$DEST/usr/local/include/cdsm/libcdsm.h" || {
    echo "en-tetes non installes dans include/cdsm" >&2; exit 1; }

PKG_CONFIG_SYSROOT_DIR="$DEST" \
PKG_CONFIG_PATH="$DEST/usr/local/lib/pkgconfig" \
    pkg-config --cflags --libs libcdsm > /dev/null

# Forme 1 : #include <libcdsm.h> (Cflags fournit -I<includedir>/cdsm).
# Forme 2 : #include <cdsm/libcdsm.h> (Cflags fournit -I<includedir>).
cat > "$DEST/consumer1.c" <<'EOF'
#include <libcdsm.h>
#include <stdio.h>
int main(void) {
    const char *v = cdsm_version();
    if (!v) return 1;
    printf("%s\n", v);
    return 0;
}
EOF
cat > "$DEST/consumer2.c" <<'EOF'
#include <cdsm/libcdsm.h>
#include <stdio.h>
int main(void) {
    const char *v = cdsm_version();
    if (!v) return 1;
    printf("%s\n", v);
    return 0;
}
EOF

PC_CFLAGS=$(PKG_CONFIG_SYSROOT_DIR="$DEST" \
    PKG_CONFIG_PATH="$DEST/usr/local/lib/pkgconfig" pkg-config --cflags libcdsm)
PC_LIBS=$(PKG_CONFIG_SYSROOT_DIR="$DEST" \
    PKG_CONFIG_PATH="$DEST/usr/local/lib/pkgconfig" pkg-config --libs libcdsm)

# shellcheck disable=SC2086
gcc -o "$DEST/consumer1" "$DEST/consumer1.c" $PC_CFLAGS $PC_LIBS
# shellcheck disable=SC2086
gcc -o "$DEST/consumer2" "$DEST/consumer2.c" $PC_CFLAGS $PC_LIBS

for c in "$DEST/consumer1" "$DEST/consumer2"; do
    out=$(LD_LIBRARY_PATH="$DEST/usr/local/lib" "$c")
    [ -n "$out" ] || { echo "cdsm_version() vide pour $c" >&2; exit 1; }
    echo "OK $c -> version $out"
done

echo "make install + pkg-config : OK (deux formes d'inclusion, lien et execution)"
