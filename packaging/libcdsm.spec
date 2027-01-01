%global debug_package %{nil}
%define _binary_payload w6.gzdio

Name:           libcdsm
Version:        1.0.3
# Release générique : pas de balise de distribution, fichier sans suffixe .fcXX.
Release:        1
Summary:        Shared memory synchronization library for LAN clusters
License:        MIT
URL:            https://gitlab.cloud4t0r.freeddns.org/cdsm/libcdsm
Source0:        %{name}-%{version}.tar.gz
BuildRequires:  autoconf automake libtool pkgconfig gcc make
BuildRequires:  openssl-devel zlib-devel

%description
libcdsm synchronizes a POSIX shared memory segment between machines on a LAN
using discovery scanning, token coordination, AES-256-GCM snapshots and
authenticated handshakes. This package includes the runtime library, public
headers, static library, pkg-config file and the demo binaries.

%prep
%setup -q

%build
%if 0%{?portable_stage:1}
# Binaires construits en base Debian 11 (glibc 2.31) par ci/build_portable_rpm.sh.
%else
[ -x configure ] || autoreconf -fi
# libcdsm est conçu pour un build hors-arbre (src/Makefile.am utilise
# -I../../include) : le build RPM se fait donc dans build-rpm/.
mkdir -p build-rpm
cd build-rpm
../configure --prefix=/usr --libdir=%{_libdir} --bindir=%{_bindir} \
    --includedir=%{_includedir} --datadir=%{_datadir} --sysconfdir=/etc
make %{?_smp_mflags}
%endif

%install
%if 0%{?portable_stage:1}
mkdir -p %{buildroot}
cp -a %{portable_stage}/. %{buildroot}/
rm -f %{buildroot}%{_libdir}/libcdsm.la
%else
make -C build-rpm install DESTDIR=%{buildroot}
rm -f %{buildroot}%{_libdir}/libcdsm.la
%endif
install -D -m 0644 packaging/RPM-GPG-KEY-cloud4t0r.asc \
    %{buildroot}%{_datadir}/keyrings/RPM-GPG-KEY-cloud4t0r.asc

%files
%license LICENSE
%doc README.md
%{_bindir}/cdsm_node
%{_bindir}/cdsm_view
%{_includedir}/cdsm
%{_libdir}/libcdsm.so*
%{_libdir}/libcdsm.a
%{_libdir}/pkgconfig/libcdsm.pc
%{_datadir}/keyrings/RPM-GPG-KEY-cloud4t0r.asc

%changelog
* Fri Jan 01 2027 Cloud4t0r <superbezo@hotmail.fr> - 1.0.3-1
- Release 1.0.3 : protocole v9 (fragmentation des snapshots/deltas),
  20 tests unitaires, couverture 81,3 %, job lint et miroir decouple.
* Wed Dec 30 2026 Cloud4t0r <superbezo@hotmail.fr> - 1.0.2-1
- Release 1.0.2 : protocole v8 (snapshots delta), job lint/fuzz/coverage
  en CI, 18 tests unitaires, correctifs de documentation.
* Tue Dec 22 2026 Cloud4t0r <superbezo@hotmail.fr> - 1.0.1-1
- Release 1.0.1 : packaging et documentation synchronises (GitHub, RPM) ;
  bibliotheque inchangee fonctionnellement depuis 1.0.0.
* Tue Dec 15 2026 Cloud4t0r <superbezo@gmail.com> - 1.0.0-1
- Initial RPM package
