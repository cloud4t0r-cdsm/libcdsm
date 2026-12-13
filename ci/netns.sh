#!/bin/sh
# ci/netns.sh — tests d'integration reseau en CI.
#
# Deux modes, choisis par le harnais :
#   - netns    : deux network namespaces relies par veth (prerequis : ip,
#                ping, unshare, nsenter) ;
#   - loopback : sans privilege, noeuds epingles sur 127.99.0.x et segments
#                SHM suffixes. Fonctionne dans un runner Docker standard qui
#                refuse unshare(CLONE_NEWUSER).
#
# Le runner GitLab Docker par defaut interdit les user namespaces (profil
# seccomp) : au lieu de sauter les tests, on bascule en loopback. Pour
# executer le mode netns, configurer le runner avec
#   privileged = true  (ou security_opt = ["seccomp=unconfined"]).

set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

MODE="${CDSM_LAB_MODE:-auto}"
if [ "$MODE" = "auto" ]; then
    if unshare -Ur true >/dev/null 2>&1; then
        MODE=netns
    else
        MODE=loopback
    fi
fi
export CDSM_LAB_MODE="$MODE"
echo "NETNS: mode $MODE"
if [ "$MODE" = "loopback" ]; then
    echo "NETNS: user namespaces indisponibles -> mode loopback sans privilege."
fi

missing_tools() {
    for tool in ip ping unshare nsenter; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            return 0
        fi
    done
    return 1
}

install_tools() {
    echo "Installation des outils netns (ip, ping, unshare, nsenter)..."
    if command -v dnf >/dev/null 2>&1; then
        # Fedora : iproute (pas iproute2), iputils (ping), util-linux (unshare).
        dnf install -y iproute iputils util-linux
    elif command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq
        apt-get install -y -qq iproute2 iputils-ping util-linux
    elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache iproute2 iputils util-linux
    else
        echo "Aucun gestionnaire de paquets supporte (dnf/apt-get/apk)." >&2
        exit 1
    fi
}

# Les outils ne sont necessaires qu'au mode netns ; le mode loopback ne
# demande que le compilateur (deja present dans l'image de build).
if [ "$MODE" = "netns" ]; then
    if missing_tools; then
        install_tools
    fi
    for tool in ip ping unshare nsenter; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo "Outil netns manquant apres installation : $tool" >&2
            echo "NETNS: bascule en mode loopback sans privilege." >&2
            export CDSM_LAB_MODE=loopback
            break
        fi
    done
fi

./autoregenere.sh
cd build/tests/netns
./run_tests.sh
