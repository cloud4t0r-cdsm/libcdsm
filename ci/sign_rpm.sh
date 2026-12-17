#!/bin/sh
# ci/sign_rpm.sh — signe des RPM avec la cle CI RPM_GPG_PRIVATE_KEY (base64,
# cle secrete binaire ou ASCII) et verifie la signature avec rpmkeys.
set -eu

if [ "$#" -lt 1 ]; then
    echo "usage: sign_rpm.sh FICHIER.rpm..." >&2
    exit 2
fi
KEY_B64="${RPM_GPG_PRIVATE_KEY:-}"
if [ -z "$KEY_B64" ]; then
    echo "sign_rpm: RPM_GPG_PRIVATE_KEY absent" >&2
    exit 1
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/rpmsign.XXXXXX")"
cleanup() {
    gpgconf --homedir "$TMP/gnupg" --kill gpg-agent >/dev/null 2>&1 || true
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM
mkdir -m 700 "$TMP/gnupg" "$TMP/rpmdb"
export GNUPGHOME="$TMP/gnupg"

printf '%s' "$KEY_B64" | base64 -d > "$TMP/key.gpg"
gpg --batch --pinentry-mode loopback --passphrase '' --import "$TMP/key.gpg" >/dev/null 2>&1
KEY_ID="${RPM_GPG_KEY_ID:-}"
if [ -z "$KEY_ID" ]; then
    KEY_ID="$(gpg --batch --with-colons --list-secret-keys |
              awk -F: '$1 == "fpr" { print $10; exit }')"
fi
if [ -z "$KEY_ID" ]; then
    echo "sign_rpm: aucune cle secrete importee" >&2
    exit 1
fi

gpg --batch --armor --export "$KEY_ID" > "$TMP/pub.asc"
rpmkeys --dbpath "$TMP/rpmdb" --import "$TMP/pub.asc" >/dev/null
for f in "$@"; do
    rpmsign --addsign --define "_gpg_name $KEY_ID" "$f" >/dev/null
    rpmkeys --dbpath "$TMP/rpmdb" --checksig "$f" >/dev/null
    echo "sign_rpm: $f signe ($KEY_ID)"
done
