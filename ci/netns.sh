#!/bin/sh
# ci/netns.sh — tests d'integration netns en CI.
#
# Prerequis de l'image : ip (iproute <-> iproute2 selon la distro), ping
# (iputils <-> iputils-ping), unshare/nsenter (util-linux). Le harnais
# tests/netns/run_tests.sh se re-execute sous `unshare -Ur`.
#
# Le runner GitLab docker standard interdit les user namespaces (le profil
# seccomp par defaut refuse unshare(CLONE_NEWUSER)) : dans ce cas le job
# saute les tests au lieu d'echouer sur un prerequis d'infrastructure.

set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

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

if missing_tools; then
    install_tools
fi

for tool in ip ping unshare nsenter; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Outil netns manquant apres installation : $tool" >&2
        exit 1
    fi
done

# Preflight : sans user namespace, le harnais ne peut pas s'isoler.
if ! unshare -Ur true >/dev/null 2>&1; then
    echo "NETNS: SKIP — user namespaces indisponibles dans ce runner." >&2
    echo "NETNS: le profil seccomp Docker par defaut refuse unshare(CLONE_NEWUSER)." >&2
    echo "NETNS: pour executer ces tests, configurer le runner runner2 avec" >&2
    echo "NETNS:   privileged = true  (ou security_opt = [\"seccomp=unconfined\"])." >&2
    exit 0
fi

./autoregenere.sh
cd build/tests/netns
./run_tests.sh
