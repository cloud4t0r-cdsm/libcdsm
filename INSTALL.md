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

> Les paquets produits par la CI ne sont pas signés GPG ; utiliser
> `--nogpgcheck` avec dnf si nécessaire.
>
> Le paquet CI est **portable** : il est construit dans une base **Debian 11
> (glibc 2.31)** avec **OpenSSL et zlib liés statiquement**. Le RPM ne dépend
> donc pas de `libssl.so.X`/`libcrypto.so.X` ni de `libz.so.1` ; il requiert
> une glibc ≥ **2.31** (Debian 11+, Ubuntu 22.04+, Fedora récent, RHEL/Rocky 9+).
> Pour une distribution avec une glibc antérieure (RHEL/Rocky 8, Debian 10…)
> ou une libc non-glibc, **installer depuis les sources** dans l'environnement
> cible (voir ci-dessous).

## Installation depuis les sources

Prérequis (Fedora) : `gcc make autoconf automake libtool pkgconf openssl-devel zlib-devel`
(OpenSSL ≥ 3.2 avec Argon2id, zlib).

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
