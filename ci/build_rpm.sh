#!/bin/sh
# ci/build_rpm.sh — construit le RPM x86_64 de libcdsm dans rpm/.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

VERSION="$(sed -n 's/^AC_INIT(\[libcdsm\], \[\([^]]*\)\].*/\1/p' configure.ac)"
if [ -z "$VERSION" ]; then
    echo "build_rpm: version introuvable dans configure.ac" >&2
    exit 1
fi

TOP="$(mktemp -d "${TMPDIR:-/tmp}/libcdsm-rpm.XXXXXX")"
trap 'rm -rf "$TOP"' EXIT
for d in BUILD BUILDROOT RPMS SOURCES SPECS SRPMS; do
    mkdir -p "$TOP/$d"
done

git archive --format=tar.gz --prefix="libcdsm-$VERSION/" HEAD \
    > "$TOP/SOURCES/libcdsm-$VERSION.tar.gz"

rpmbuild -bb --define "_topdir $TOP" packaging/libcdsm.spec

mkdir -p "$ROOT/rpm"
rm -f "$ROOT"/rpm/libcdsm-*.rpm
cp "$TOP"/RPMS/x86_64/libcdsm-*.rpm "$ROOT/rpm/"
ls -l "$ROOT"/rpm/libcdsm-*.rpm
if [ -n "${RPM_GPG_PRIVATE_KEY:-}" ] || [ "${RPM_SIGN_REQUIRED:-0}" = "1" ] || \
   [ "${CI_COMMIT_BRANCH:-}" = "main" ] || [ -n "${CI_COMMIT_TAG:-}" ]; then
    "$ROOT/ci/sign_rpm.sh" "$ROOT"/rpm/libcdsm-*.rpm
fi
