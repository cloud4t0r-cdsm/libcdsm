autoheader
libtoolize
aclocal
autoconf
automake --add-missing
mkdir -p build
autoreconf -i
cd build
../configure
make
