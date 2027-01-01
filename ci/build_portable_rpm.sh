#!/bin/sh
# ci/build_portable_rpm.sh — RPM x86_64 portable (baseline Debian 11 / glibc 2.31).
#
# Les binaires sont compilés dans un conteneur Debian 11 (buildpack-deps:bullseye,
# sans APT) avec OpenSSL 3.5.4 et zlib 1.3.1 statiques (-fPIC). Le RPM est
# ensuite empaqueté sur l'hôte avec rpmbuild via un staging prébuilt.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

VERSION="$(sed -n 's/^AC_INIT(\[libcdsm\], \[\([^]]*\)\].*/\1/p' configure.ac)"
if [ -z "$VERSION" ]; then
    echo "build_portable_rpm: version introuvable dans configure.ac" >&2
    exit 1
fi
IMAGE="${PORTABLE_IMAGE:-buildpack-deps:bullseye}"
OPENSSL_VERSION="${OPENSSL_VERSION:-3.5.4}"
ZLIB_VERSION="${ZLIB_VERSION:-1.3.1}"
JOBS="${JOBS:-4}"

if ! command -v docker >/dev/null 2>&1 || ! command -v rpmbuild >/dev/null 2>&1; then
    echo "build_portable_rpm: docker et rpmbuild requis" >&2
    exit 1
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/libcdsm-portable.XXXXXX")"
DOCKER_NAME="libcdsm-portable-$$-$(date +%s%N)-${CI_JOB_ID:-0}"
cleanup() {
    docker rm -f "$DOCKER_NAME" >/dev/null 2>&1 || true
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

mkdir -p "$TMP/src/libcdsm-$VERSION" "$TMP/stage" \
    "$TMP/top/BUILD" "$TMP/top/BUILDROOT" "$TMP/top/RPMS" \
    "$TMP/top/SOURCES" "$TMP/top/SPECS" "$TMP/top/SRPMS"
tar -C "$ROOT" \
    --exclude=.git --exclude=build --exclude='build-*' \
    --exclude=autom4te.cache --exclude=rpm --exclude='*.tar.gz' \
    -cf - . | tar -C "$TMP/src/libcdsm-$VERSION" -xf -
( cd "$TMP/src/libcdsm-$VERSION" && autoreconf -fi >/dev/null 2>&1 )
tar -C "$TMP/src" -czf "$TMP/top/SOURCES/libcdsm-$VERSION.tar.gz" "libcdsm-$VERSION"

CONTAINER_SCRIPT=$(cat <<'CONTAINER'
exec 3>&1
exec 1>&2
JOBS="${JOBS:-4}"
mkdir -p /work /stage /opt/cdsm-static
cat > /work/source.tar.gz
tar -C /work -xzf /work/source.tar.gz
SRCDIR="/work/libcdsm-${LIB_VERSION}"
echo "[portable] jobs=$JOBS nproc=$(nproc) source extraite"

echo "[portable] OpenSSL ${OPENSSL_VERSION} statique"
cd /tmp
curl --connect-timeout 15 --max-time 240 --retry 3 -fsSL -o openssl.tar.gz "https://www.openssl.org/source/openssl-${OPENSSL_VERSION}.tar.gz"
tar -xzf openssl.tar.gz
cd "openssl-${OPENSSL_VERSION}"
./Configure no-shared no-tests no-docs no-module no-dso -fPIC \
    --prefix=/opt/cdsm-static --libdir=lib >/dev/null 2>&1
make -j"$JOBS" >/dev/null
make install_sw >/dev/null
echo "[portable] OpenSSL ok"

echo "[portable] zlib ${ZLIB_VERSION} statique"
cd /tmp
curl --connect-timeout 15 --max-time 120 --retry 3 -fsSL -o zlib.tar.gz "https://github.com/madler/zlib/releases/download/v${ZLIB_VERSION}/zlib-${ZLIB_VERSION}.tar.gz"
tar -xzf zlib.tar.gz
cd "zlib-${ZLIB_VERSION}"
CFLAGS="-O2 -fPIC" ./configure --static --prefix=/opt/cdsm-static >/dev/null
make -j"$JOBS" >/dev/null
make install >/dev/null
echo "[portable] zlib ok"

echo "[portable] build libcdsm"
cd "$SRCDIR"
mkdir build
cd build
CPPFLAGS="-I/opt/cdsm-static/include" LDFLAGS="-L/opt/cdsm-static/lib" \
    LIBS="-ldl -lpthread" ../configure --prefix=/usr --libdir=/usr/lib64 \
    --bindir=/usr/bin --includedir=/usr/include --datadir=/usr/share \
    --sysconfdir=/etc >&2
make -j"$JOBS" >&2
make DESTDIR=/stage install >&2
rm -f /stage/usr/lib64/libcdsm.la
echo "[portable] staging libcdsm ok"
tar -C /stage -cf - . >&3
CONTAINER
)

echo "[portable] libcdsm $VERSION (Debian 11 / glibc 2.31, jobs=$JOBS)" >&2
docker run --rm --name "$DOCKER_NAME" -i \
    -e LIB_VERSION="$VERSION" \
    -e OPENSSL_VERSION="$OPENSSL_VERSION" \
    -e ZLIB_VERSION="$ZLIB_VERSION" \
    -e JOBS="$JOBS" \
    "$IMAGE" sh -eu -c "$CONTAINER_SCRIPT" \
    < "$TMP/top/SOURCES/libcdsm-$VERSION.tar.gz" > "$TMP/stage.tar"
tar -C "$TMP/stage" -xf "$TMP/stage.tar"

echo "[portable] rpmbuild libcdsm" >&2
rpmbuild -bb --nodeps --define "_topdir $TMP/top" \
    --define "portable_stage $TMP/stage" \
    "$TMP/src/libcdsm-$VERSION/packaging/libcdsm.spec" >&2

mkdir -p "$ROOT/rpm"
rm -f "$ROOT"/rpm/libcdsm-*.rpm
cp "$TMP"/top/RPMS/x86_64/libcdsm-*.rpm "$ROOT/rpm/"
ls -l "$ROOT"/rpm/libcdsm-*.rpm
if [ -n "${RPM_GPG_PRIVATE_KEY:-}" ] || [ "${RPM_SIGN_REQUIRED:-0}" = "1" ] || \
   [ "${CI_COMMIT_BRANCH:-}" = "main" ] || [ -n "${CI_COMMIT_TAG:-}" ]; then
    "$ROOT/ci/sign_rpm.sh" "$ROOT"/rpm/libcdsm-*.rpm
fi
