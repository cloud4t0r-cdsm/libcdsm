autoheader
libtoolize
aclocal
autoheader
autoconf
automake --add-missing
mkdir -p build
cd build
../configure
make
