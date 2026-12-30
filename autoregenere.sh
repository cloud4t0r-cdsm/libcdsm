#!/bin/sh
set -eu
autoheader
libtoolize
aclocal
autoconf
automake --add-missing
mkdir -p build
autoreconf -i
cd build || exit 1
../configure
make
