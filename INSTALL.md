# Installation de libcdsm

## Paquet RPM (x86_64)

Le pipeline GitLab produit `libcdsm-1.0.0-1.x86_64.rpm` en artifact
(`expire_in: never`) dans le job `rpm-job` (téléchargeable depuis l'UI du
pipeline ou via l'API `/jobs/:id/artifacts`) et, sur tag, dans le registre
Generic Packages du projet (`/packages/generic/libcdsm/<tag>/<fichier>`).

Le RPM CI est produit par `ci/build_portable_rpm.sh` (conteneur Debian 11,
> OpenSSL/zlib statiques). `ci/build_rpm.sh` reste un build RPM natif local.

```sh
# depuis un artifact de pipeline téléchargé, ou depuis le registre de paquets
sudo dnf install ./libcdsm-1.0.0-1.x86_64.rpm
# ou
sudo rpm -Uvh ./libcdsm-1.0.0-1.x86_64.rpm
sudo ldconfig
```

Le RPM installe :

- `libcdsm.so.1` / `libcdsm.so`, `libcdsm.a` ;
- les en-têtes dans `/usr/include/cdsm/` ;
- `libcdsm.pc` dans `/usr/lib64/pkgconfig/` ;
- les binaires de démonstration `cdsm_node` et `cdsm_view` dans `/usr/bin/`.

Vérification :

```sh
pkg-config --modversion libcdsm
pkg-config --cflags --libs libcdsm
```

> Les paquets CI sont **signés GPG** (voir §Vérification ci-dessous).
>
> Le paquet CI est **portable** : il est construit dans une base **Debian 11
> (glibc 2.31)** avec **OpenSSL et zlib liés statiquement**. Le RPM ne dépend
> donc pas de `libssl.so.X`/`libcrypto.so.X` ni de `libz.so.1` ; il requiert
> une glibc ≥ **2.31** (Debian 11+, Ubuntu 22.04+, Fedora récent, RHEL/Rocky 9+).
> Pour une distribution avec une glibc antérieure (RHEL/Rocky 8, Debian 10…)
> ou une libc non-glibc, **installer depuis les sources** dans l'environnement
> cible (voir ci-dessous).

## Vérification de la signature RPM

Les paquets sont signés avec la clé `Cloud4t0r RPM Signing
<superbezo@gmail.com>` :

- empreinte : `96212C2ED364CDF09CDD09CAFF491709126ABD7C` ;
- validité : jusqu'au 2029-12-31 ;
- clé publique dans le dépôt : `packaging/RPM-GPG-KEY-cloud4t0r.asc`
  (également installée par le RPM dans
  `/usr/share/keyrings/RPM-GPG-KEY-cloud4t0r.asc`).

Importer la clé publique puis vérifier avant installation :

```sh
curl -fsSL https://gitlab.cloud4t0r.freeddns.org/cdsm/libcdsm/-/raw/main/packaging/RPM-GPG-KEY-cloud4t0r.asc \
    | sudo rpm --import -
rpm --checksig ./libcdsm-1.0.0-1.x86_64.rpm
# ou : rpmkeys --checksig ./libcdsm-1.0.0-1.x86_64.rpm
```

Sur un dépôt GitLab privé, utiliser une copie locale de
`packaging/RPM-GPG-KEY-cloud4t0r.asc` à la place de l'URL. Le paquet
`cbash` est signé par la même clé.

## Installation depuis les sources

Prérequis : `gcc make autoconf` (≥ 2.69) `automake libtool pkg-config`,
zlib et OpenSSL ≥ 3.2 avec Argon2id. Paquets : Fedora
`gcc make autoconf automake libtool pkgconf openssl-devel zlib-devel` ;
Debian/Ubuntu `build-essential autoconf automake libtool pkg-config libssl-dev zlib1g-dev`.

> **OpenSSL < 3.2** (Debian 10/11/12, Ubuntu 22.04…) : compiler OpenSSL 3.5.4
> puis exporter les chemins avant `./autoregenere.sh` :
>
> ```sh
> curl -fsSL -o /tmp/openssl-3.5.4.tar.gz \
>   https://www.openssl.org/source/openssl-3.5.4.tar.gz
> tar -C /tmp -xzf /tmp/openssl-3.5.4.tar.gz
> ( cd /tmp/openssl-3.5.4 && ./Configure no-shared no-tests no-docs \
>   no-module no-dso -fPIC --prefix=/opt/openssl --libdir=lib && \
>   make -j4 && sudo make install_sw )
> export CPPFLAGS="-I/opt/openssl/include"
> export LDFLAGS="-L/opt/openssl/lib"
> export LIBS="-ldl -lpthread"
> ```
>
> Conserver ces variables pour la compilation de `cbash` (son Makefile
> utilise `CPPFLAGS` et `LDFLAGS`).

```sh
git clone https://gitlab.cloud4t0r.freeddns.org/cdsm/libcdsm.git
cd libcdsm
./autoregenere.sh          # autoreconf + configure + make dans build/
cd build
make check                 # 13/0 attendu
sudo make install
sudo ldconfig
```

Par défaut l'installation va sous `/usr/local` (bibliothèque, en-têtes
installeés dans `include/cdsm/`, `libcdsm.pc`). Pour un préfixe personnalisé :

```sh
./configure --prefix=/opt/cdsm
make -j4
sudo make install
```

> Matrice validée le 2026-12-17 : RPM portable sur Fedora 44 (glibc 2.43) et
> Rocky Linux 9.9 (glibc 2.34) ; sources sur Debian 10 (glibc 2.28), Debian 11
> (glibc 2.31) et Ubuntu 22.04 (glibc 2.35), avec OpenSSL 3.5.4 statique pour
> ces trois dernières.

Utilisation par `pkg-config` avec un préfixe non standard :

```sh
export PKG_CONFIG_PATH=/opt/cdsm/lib/pkgconfig
pkg-config --cflags --libs libcdsm
```

## Compilation d'un programme

```c
#include <cdsm/libcdsm.h>

int main(void) {
    printf("libcdsm %s\n", cdsm_version());
    return 0;
}
```

```sh
cc main.c $(pkg-config --cflags --libs libcdsm) -o demo
```
