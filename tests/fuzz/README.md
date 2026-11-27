# Fuzzing du parseur — libcdsm

Cible : `tests/fuzz/fuzz_frame.c`. Trois chemins par entrée :

1. **Transport** : `cdsm_recv_block_max()` sur un `socketpair` — magic,
   version, type, `payload_len`, CRC32, bornes d'allocation.
2. **Header crypto + GCM** : parsing brut `epoch|orig_size|cipher_size|nonce`,
   puis `cdsm_decrypt_uncompress()` avec un secret fixe et l'AAD v5. Indépendant
   du CRC de transport, donc les mutations atteignent réellement OpenSSL.
3. **Aller-retour** : `cdsm_compress_encrypt()` puis
   `cdsm_decrypt_uncompress()` sur l'entrée.

`cdsm_log_silent = 1` évite un fichier de log par itération.

## Build libFuzzer (recommandé)

```sh
cd libcdsm
clang -g -O1 -fsanitize=fuzzer,address,undefined \
  -DFUZZ_USE_LIBFUZZER -Iinclude \
  tests/fuzz/fuzz_frame.c \
  $(ls src/*.c | grep -vE 'sample|cdsm_view|cdsm_node') \
  -lcrypto -lz -lpthread -o /tmp/fuzz_frame

mkdir -p /tmp/fuzz_corpus
/tmp/fuzz_frame -max_len=65536 -timeout=5 /tmp/fuzz_corpus
```

Les entrées intéressantes sont ajoutées au corpus ; les crashes sont écrits
`crash-*` dans le répertoire courant. Reproduire :

```sh
/tmp/fuzz_frame /tmp/fuzz_corpus/crash-...
```

## Build sans clang (rejouer un fichier)

```sh
gcc -g -O1 -fsanitize=address,undefined -Iinclude \
  tests/fuzz/fuzz_frame.c \
  $(ls src/*.c | grep -vE 'sample|cdsm_view|cdsm_node') \
  -lcrypto -lz -lpthread -o /tmp/fuzz_frame_file

printf '' > /tmp/seed_empty
/tmp/fuzz_frame_file /tmp/seed_empty
```

## Seeds utiles

Le corpus peut partir vide : le chemin « transport » est facile à couvrir par
mutation. Pour atteindre GCM/zlib plus vite, ajouter des trames valides
produites par un nœud de test (`build/src/sample` ou le lab netns) ou par un
petit programme qui appelle `cdsm_compress_encrypt` avec un secret fixe.

## Ce que la cible ne couvre pas

- La logique multi-thread (`update_dsm`/`update_shm`) : elle est couverte par
  les tests unitaires et le harnais netns.
- Les très grandes trames (> 64 Kio dans cette cible) : borne volontaire pour
  éviter les allocations de 268 Mio par itération.
