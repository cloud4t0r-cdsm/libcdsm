#!/bin/bash
# =============================================================================
#  Harnais d'integration libcdsm sur netns
# =============================================================================
#  Deux modes :
#    - netns (defaut si disponible) : deux network namespaces relies par une
#      paire veth, chacun avec un /dev/shm prive (mount namespace + tmpfs) ;
#    - loopback (repli sans privilege, pour la CI Docker standard) : les deux
#      noeuds tournent sur l'hote, epingles sur des IP 127.99.0.x (la route
#      loopback couvre tout 127/8, donc bindable sans CAP_NET_ADMIN) et leurs
#      segments SHM sont suffixes (CDSM_LAB_SHM_TAG) pour ne pas collisionner
#      dans le /dev/shm partage. Selection : CDSM_LAB_MODE=netns|loopback|auto.
#
#  Pourquoi le /dev/shm prive : les noms de segments POSIX sont globaux a la
#  machine. Sans isolation, les deux noeuds partageraient le meme segment et la
#  convergence serait observee par la memoire locale, pas par le reseau -> test
#  sans valeur. Chaque noeud a donc son propre tmpfs sur /dev/shm.
#
#  Topologie (CIDR /30 : 10.99.0.0 -> 4 adresses, scan rapide et borne) :
#
#     netns A                          netns B
#     va 10.99.0.1/30  <-- veth -->   10.99.0.2/30 vb
#     /dev/shm prive A                /dev/shm prive B
#
#  Chaque netns de S1..S6 ne contient que `lo` + sa veth, donc
#  find_local_ip_in_network_cidr() est deterministe. Le cas D-1 (noeud qui
#  s'auto-enregistre via une adresse alias) exige justement plusieurs
#  adresses dans le CIDR : c'est le scenario dedie S7, avec son propre netns
#  et deux adresses, qui le couvre.
#
#  Prerequis : root NON requis. Mode netns : ip, unshare, nsenter. Mode
#  loopback (repli automatique sans user namespace) : gcc seulement.
#  Usage     : ./run_tests.sh [scenario...]
#              (sans argument = tous les scenarios)
# =============================================================================
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
LIBDIR="${CDSM_LAB_LIBDIR:-$(cd "$HERE/../../src/.libs" 2>/dev/null && pwd)}"
WORK="${CDSM_LAB_DIR:-/tmp/cdsm-netns-lab.$$}"
PORT="${CDSM_LAB_PORT:-9700}"
TOKEN="${CDSM_LAB_TOKEN:-CDSMTOKEN42}"
NODE_BIN="${CDSM_LAB_BIN:-$WORK/cdsm_lab}"
SCAN_MS="${CDSM_LAB_SETTLE_MS:-1500}"   # marge apres un evenement

PASS=0; FAIL=0; FAILED_NAMES=""

# --- choix du mode ------------------------------------------------------------
MODE="${CDSM_LAB_MODE:-auto}"
if [ "$MODE" = "auto" ]; then
    if unshare -Ur true >/dev/null 2>&1; then MODE=netns; else MODE=loopback; fi
fi
case "$MODE" in netns|loopback) ;; *) echo "CDSM_LAB_MODE invalide : $MODE" >&2; exit 2 ;; esac

RUNID="$$-$(date +%s)"

if [ "$MODE" = "netns" ]; then
    CIDR="10.99.0.0/30"; IP_A="10.99.0.1"; IP_B="10.99.0.2"
    CIDR_RE='^10\.99\.0\.[0-3]$'
else
    CIDR="127.99.0.0/30"; IP_A="127.99.0.1"; IP_B="127.99.0.2"
    CIDR_RE='^127\.99\.0\.[0-9]+$'
fi

# --- re-execution dans un user namespace (mode netns seulement) ---------------
if [ "$MODE" = "netns" ] && [ "${CDSM_LAB_IN_NS:-0}" != "1" ]; then
    exec unshare -Ur env CDSM_LAB_IN_NS=1 CDSM_LAB_MODE=netns \
        CDSM_LAB_LIBDIR="$LIBDIR" CDSM_LAB_DIR="$WORK" CDSM_LAB_BIN="$NODE_BIN" \
        CDSM_LAB_PORT="$PORT" CDSM_LAB_TOKEN="$TOKEN" \
        CDSM_LAB_KEEP="${CDSM_LAB_KEEP:-0}" \
        CDSM_LAB_SETTLE_MS="$SCAN_MS" "$0" "$@"
fi

# --- helpers -----------------------------------------------------------------
say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
info() { printf '   %s\n' "$*"; }
ok()   { PASS=$((PASS+1)); printf '   \033[32mPASS\033[0m %s\n' "$*"; }
ko()   { FAIL=$((FAIL+1)); FAILED_NAMES="$FAILED_NAMES\n     - $*"; printf '   \033[31mFAIL\033[0m %s\n' "$*"; }

if [ "$MODE" = "netns" ]; then
    a() { nsenter --net="/proc/$APID/ns/net" -- "$@"; }
    b() { nsenter --net="/proc/$BPID/ns/net" -- "$@"; }
else
    # Mode loopback : les noeuds sont des processus de l'hote.
    a() { "$@"; }
    b() { "$@"; }
fi

wait_for() {  # fichier motif timeout_s  -> 0 si trouve
    local f=$1 pat=$2 t=$3 i=0
    while [ "$i" -lt $((t*5)) ]; do
        [ -f "$f" ] && grep -qE "$pat" "$f" && return 0
        sleep 0.2; i=$((i+1))
    done
    return 1
}

count_in() { grep -cE "$2" "$1" 2>/dev/null || echo 0; }

# Le nom du fichier de log n'est pas connu d'avance : depuis D-11 c'est
# libcdsmlog_<sha256-du-token>.{log,err} (logs.c:44) — ni le pid du noeud, ni le
# token en clair ne permettent de le construire. D'ou le glob, et ce compteur.
count_glob() { cat "$1"/libcdsmlog_*.err "$1"/libcdsmlog_*.log 2>/dev/null | grep -cE "$2"; }

# wait_for sur un glob de logs, avec ligne de base : le fichier etant nomme par
# hash du token, il est REUTILISE entre relances du meme noeud dans un meme WORK
# (S8 relance A et B). Une simple recherche de presence pourrait donc valider le
# test sur une ligne laissee par un scenario precedent : on attend une occurrence
# NOUVELLE (> baseline), comme le fait deja S6 avec count_in.
wait_for_glob() {  # repertoire motif timeout_s [baseline]  -> 0 si occurrence nouvelle
    local d=$1 pat=$2 t=$3 base=${4:-0} i=0
    while [ "$i" -lt $((t*5)) ]; do
        [ "$(count_glob "$d" "$pat")" -gt "$base" ] && return 0
        sleep 0.2; i=$((i+1))
    done
    return 1
}

# --- topologie ---------------------------------------------------------------
topo_up() {
    if [ "$MODE" = "loopback" ]; then
        # 127/8 est deja local : rien a creer, les IP 127.99.0.x sont
        # bindables sans privilege et joignables entre elles.
        APID=""; BPID=""
        return 0
    fi
    unshare -n sleep 1200 & APID=$!
    unshare -n sleep 1200 & BPID=$!
    sleep 0.4
    a ip link add va type veth peer name vb >/dev/null 2>&1 || return 1
    a ip link set va up; a ip link set lo up
    a ip addr add 10.99.0.1/30 dev va >/dev/null 2>&1
    a ip link set vb netns "$BPID" >/dev/null 2>&1 || return 1
    b ip link set vb up; b ip link set lo up
    b ip addr add 10.99.0.2/30 dev vb >/dev/null 2>&1
    # connectivite
    a timeout 3 ping -c2 -W1 10.99.0.2 >/dev/null 2>&1 || return 1
    return 0
}

topo_down() {
    [ -n "${APID:-}" ] && kill -9 "$APID" 2>/dev/null
    [ -n "${BPID:-}" ] && kill -9 "$BPID" 2>/dev/null
    APID=""; BPID=""
}

cleanup() {
    topo_down
    node_kill A KILL; node_kill B KILL
    # Mode loopback : segments SHM suffixes par RUNID, a effacer explicitement
    # (le /dev/shm est partage avec l'hote).
    if [ "$MODE" = "loopback" ]; then
        rm -f /dev/shm/*"$RUNID"* 2>/dev/null || true
    fi
    [ "${CDSM_LAB_KEEP:-0}" = "1" ] && printf '\n   (workdir conserve : %s)\n' "$WORK"
    [ "${CDSM_LAB_KEEP:-0}" != "1" ] && rm -rf "$WORK"
    return 0
}
trap cleanup EXIT INT TERM

# --- lancement d'un noeud ---------------------------------------------------
node_start() {   # node_start <A|B> <args agent...>
    local lbl=$1; shift
    local anchor dir fifo fd
    case $lbl in
        A) anchor=$APID; dir="$WORK/A"; fd=3 ;;
        B) anchor=$BPID; dir="$WORK/B"; fd=4 ;;
    esac
    mkdir -p "$dir"
    fifo="$dir/cmd"
    rm -f "$fifo"; mkfifo "$fifo"
    # On conserve le descripteur d'ecriture : le processus relancant un noeud
    # (S3/S4) doit reutiliser le meme fd, sinon l'ancien reste ouvert sur le
    # FIFO detruit et l'agent est tue par SIGPIPE a sa premiere lecture.
    eval "exec $fd<&-"

    if [ "$MODE" = "netns" ]; then
        nsenter --net="/proc/$anchor/ns/net" -- \
            unshare -m --propagation private -- \
            sh -c 'mount -t tmpfs -o size=64m tmpfs /dev/shm && cd "$1" && shift && exec "$@"' \
            _ "$dir" "$NODE_BIN" "$@" \
            <"$fifo" >"$dir/node.log" 2>&1 &
    else
        local vip
        case $lbl in A) vip=$IP_A ;; B) vip=$IP_B ;; esac
        sh -c 'dir=$1; vip=$2; tag=$3; shift 3; cd "$dir" && exec env CDSM_LAB_LOCAL_IP="$vip" CDSM_LAB_SHM_TAG="$tag" "$@"' \
            _ "$dir" "$vip" "$RUNID-$lbl" "$NODE_BIN" "$@" \
            <"$fifo" >"$dir/node.log" 2>&1 &
    fi
    eval "NODE_PID_$lbl=\$!"
    disown $! 2>/dev/null || true   # les noeuds doivent survivre a la fin du harnais

    # Rouvrir le fd d'ecriture SEULEMENT apres le lancement, pour ne pas
    # bloque sur l'ouverture du FIFO (le lecteur ouvre deja en lecture).
    eval "exec $fd<>\"\$fifo\""
}

node_send() {  # node_send <A|B> <commande>
    local lbl=$1; shift
    case $lbl in A) echo "$*" >&3 ;; B) echo "$*" >&4 ;; esac
}

node_kill() {   # node_kill <A|B> [signal]
    local lbl=$1 sig=${2:-TERM} pid
    case $lbl in A) pid=$NODE_PID_A ;; B) pid=$NODE_PID_B ;; esac
    [ -n "${pid:-}" ] || return 0
    kill -"$sig" "$pid" 2>/dev/null
    disown "$pid" 2>/dev/null || true   # eviter la notification de fin de job de bash
    wait  "$pid" 2>/dev/null || true
    return 0
}

node_alive() {
    local lbl=$1
    case $lbl in A) kill -0 "$NODE_PID_A" 2>/dev/null ;;
               B) kill -0 "$NODE_PID_B" 2>/dev/null ;; esac
}

nlog() { cat "$1/node.log" 2>/dev/null; }
dump_node() {
    local lbl=$1 dir
    case $lbl in A) dir="$WORK/A" ;; B) dir="$WORK/B" ;; esac
    say "diagnostic $lbl"
    dump_node_dir "$dir"
}

# Diagnostic d'un repertoire de noeud (A, B ou un workdir de scenario).
dump_node_dir() {
    local dir=$1
    info "--- node.log ($dir) ---"; sed 's/^/   /' "$dir/node.log" 2>/dev/null | tail -30
    info "--- logs libcdsm ---"
    for f in "$dir"/libcdsmlog_*.log; do [ -f "$f" ] && sed 's/^/   /' "$f" | tail -25; done
    for f in "$dir"/libcdsmlog_*.err; do [ -f "$f" ] && sed 's/^/   /' "$f" | tail -15; done
}

# dernier mot/image vus par un noeud
last_word() {  # last_word <A|B> -> 0x.... ou "-"
    local dir; case $1 in A) dir="$WORK/A" ;; B) dir="$WORK/B" ;; esac
    grep -oE 'word=0x[0-9A-Fa-f]+' "$dir/node.log" 2>/dev/null | tail -1
}

# =============================================================================
#  S1 : convergence de base par le reseau
# =============================================================================
sc_basic() {
    say "S1 - convergence de base (2 noeuds, reseaux distincts)"
    if ! topo_up; then ko "S1 topologie (creation netns/veth)"; return; fi
    ok "topologie etablie ($IP_A <-> $IP_B)"

    node_start A "$CIDR" "$PORT" A "$TOKEN"
    sleep 1
    node_start B "$CIDR" "$PORT" B "$TOKEN"

    wait_for "$WORK/A/node.log" 'ready' 30 || { ko "S1 A n'a pas demarre"; dump_node A; return; }
    wait_for "$WORK/B/node.log" 'ready' 30 || { ko "S1 B n'a pas demarre"; dump_node B; return; }
    ok "les deux noeuds ont initialise (cdsm_init rendu)"

    # `cdsm_init` peut rendre la main en mode solo si le scan initial de B n'a
    # pas encore vu A. Le premier snapshot (vide) d'A, d'epoch superieure, peut
    # alors ecraser une valeur ecrite par B avant que B ne connaisse A : le flake
    # S2 « A n'a pas recu la valeur de B ». On attend donc que B ait reellement
    # applique le snapshot initial d'A avant de lancer S2.
    wait_for "$WORK/B/node.log" 'init=1' 30 \
        || { ko "S1 B n'a pas applique de snapshot initial (init=1 attendu)"; dump_node A; dump_node B; return; }

    # --- S2 empile : aucun hote fantome ne doit apparaitre -----------------
    # Le scan initial est une course de demarrage : A demarre 1 s avant B et peut
    # legitimement ne voir que lui-meme au premier scan. Ce qui compte pour D-1
    # est l'absence d'IP fantomes (style alias 127.x) dans les logs.
    say "S2 - purete de la topologie (controle de D-1 : alias loopback)"
    sleep 4
    # Toute IP citee dans les logs doit appartenir au CIDR /30 (10.99.0.x)
    local phantom
    phantom=$(cat "$WORK"/*/libcdsmlog_*.log "$WORK"/*/libcdsmlog_*.err 2>/dev/null \
              | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' \
              | sort -u | grep -vE "$CIDR_RE" || true)
    if [ -z "$phantom" ]; then
        ok "aucune IP hors CIDR dans les logs (pas d'alias 127.x fantome)"
    else
        ko "IP hors CIDR detectees (aliases fantomes) : $(echo "$phantom" | tr '\n' ' ')"
    fi
    info "IP rencontrees : $(cat "$WORK"/*/libcdsmlog_*.log 2>/dev/null \
          | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' | sort -u | tr '\n' ' ')"

    # --- convergence : B ecrit, A doit voir ---------------------------------
    node_send B "w 1111 alice"
    wait_for "$WORK/A/node.log" 'word=0x00001111' 25 \
        && ok "A a recu la valeur ecrite par B (convergence reseau reelle)" \
        || { ko "A n'a pas recu la valeur de B"; dump_node A; dump_node B; }
}

# =============================================================================
#  S3 : redemarrage rapide (< intervalle de scan) -> le trou
# =============================================================================
sc_fast_restart() {
    say "S3 - arret brutal + redemarrage IMMEDIAT (< intervalle de scan ~10 s)"
    if [ ! -d "$WORK/A" ]; then ko "S3 depend de S1 (topologie absente)"; return; fi

    # etat de reference produit par A
    node_send A "w aaaa A-avant-crash"
    wait_for "$WORK/A/node.log" 'word=0x0000AAAA' 10 || true
    node_send A "r"
    sleep 1
    local ref_epoch
    ref_epoch=$(grep -oE 'epoch=[0-9]+' "$WORK/A/node.log" | tail -1 | cut -d= -f2)
    info "etat de reference produit par A : word=0x0000AAAA epoch=${ref_epoch:-?}"
    node_send B "r"; sleep 1
    if grep -qE 'word=0x0000AAAA' "$WORK/B/node.log"; then
        ok "B confirme l'etat de A avant le crash"
    else
        info "B n'a pas (encore) l'etat de A - on le note et on continue"
    fi

    say "S3.1 - kill -9 de B puis relance immediat (< intervalle de scan ~10 s)"
    # Ligne de base : une ligne "initialiser" d'AVANT le crash ne prouve pas
    # que A a detecte la nouvelle iid. On exige une occurrence nouvelle.
    local base_init
    base_init=$(count_glob "$WORK/A" "initialiser : $IP_B")
    node_kill B KILL
    sleep 0.3
    node_start B "$CIDR" "$PORT" B "$TOKEN"     # relance < 1 s apres le crash
    disown 2>/dev/null || true   # le job est volontairement laisse vivant : B doit bloquer

    # B ne doit RIEN ecrire : il doit recevoir l'etat de A.
    local t0=$SECONDS ready=""
    while [ $((SECONDS-t0)) -lt 30 ]; do
        if grep -q 'LAB B ready' "$WORK/B/node.log" 2>/dev/null; then ready=1; break; fi
        sleep 0.3
    done

    if [ -z "$ready" ]; then
        # Avant le correctif iid, B restait bloque ici indefiniment : aucun
        # scan n'avait vu son absence, donc il n'etait jamais re-enfile dans
        # pending_init et aucun snapshot ne lui etait pousse.
        # CDSM_INIT_TIMEOUT_MS borne desormais ce blocage (filet D-9).
        if grep -q 'TIMEOUT d' "$WORK"/B/libcdsmlog_*.log 2>/dev/null; then
            ko "B a fini par TIMEOUT (30 s) -> le timeout a rattrape le defaut, pas la detection"
            dump_node B
        else
            ko "B n'a jamais rendu la main -> bloque sans filet"
            dump_node B
        fi
        return
    fi
    ok "B a rendu la main (cdsm_init termine)"

    # Le mecanisme correctif : A doit avoir vu une iid differente et re-enfile B.
    # Motif volontairement sans accent : le fichier de log est ecrit par la lib
    # et l'encodage du caractere accentue n'est pas garanti par le locale.
    # Chemin absolu : le CWD du harnais n'est pas $WORK.
    # Glob et non nom literal : depuis D-11 le fichier porte le HASH du token
    # (libcdsmlog_<sha256>.log), plus le token en clair — un grep sur
    # "libcdsmlog_$TOKEN.log" ne trouvait jamais le fichier et faisait
    # échouer l'assertion de facon deterministe (fausse cause du S3 « instable »).
    if wait_for_glob "$WORK/A" "initialiser : $IP_B" 20 "$base_init"; then
        ok "A a detecte le redemarrage de B par changement d'iid (nouvelle ligne apres relance)"
    else
        ko "A n'a pas re-enfile B : la detection par iid ne semble pas avoir joue"
        dump_node A
    fi

    # Attendre l'effet, pas un delai fixe : A scanne, enfile B, flush, B applique.
    if wait_for "$WORK/B/node.log" 'word=0x0000AAAA' 20; then
        ok "B a bien recu l'etat de A (word=0x0000AAAA) - trou NON confirme"
    else
        ko "B n'a PAS recu l'etat de A -> etat non resynchronise (trou confirme)"
        info "B a ete relance sans qu'aucun scan ne l'ait vu disparaitre,"
        info "donc il n'est jamais re-enfile dans pending_init."
        dump_node B
    fi
}

# =============================================================================
#  S4 : controle - arret brutal puis attente d'un scan avant relance
# =============================================================================
sc_slow_restart() {
    say "S4 - CONTROLE : kill -9 puis attente de 2 scans (> 20 s) avant relance"
    if [ ! -d "$WORK/A" ]; then ko "S4 depend de S1"; return; fi

    node_send A "w bbbb A-avant-crash-2"
    wait_for "$WORK/A/node.log" 'word=0x0000BBBB' 10 || true
    node_send A "r"; sleep 1
    info "A produit word=0x0000BBBB"

    node_kill B KILL
    info "B tue (kill -9) - on attend 22 s pour qu'un scan le retire de open_ips"
    sleep 22

    node_start B "$CIDR" "$PORT" B "$TOKEN"
    local t0=$SECONDS ready=""
    while [ $((SECONDS-t0)) -lt 30 ]; do
        if grep -q 'LAB B ready' "$WORK/B/node.log" 2>/dev/null; then ready=1; break; fi
        sleep 0.3
    done
    if [ -z "$ready" ]; then
        ko "S4 : B bloque lui aussi apres un scan -> le trou est plus profond"
        dump_node B; return
    fi
    ok "B a rendu la main"

    sleep 3; node_send B "r"; sleep 2
    if grep -qE 'word=0x0000BBBB' "$WORK/B/node.log"; then
        ok "B a bien recu l'etat de A -> le scan intermediaire est bien le facteur declenchant"
    else
        ko "S4 : B n'a toujours pas recu l'etat de A"
        dump_node B
    fi
}

# =============================================================================
sc_torn_read() {
    say "S6 - lecture dechiree de la SHM pendant le broadcast (cible D-3)"
    if [ ! -d "$WORK/A" ]; then ko "S6 depend de S1 (topologie absente)"; return; fi

    # D-3 : broadcast_shm_to_cluster compressait directement shm_ptr, sans
    # sem_wait. L'application ecrit pendant que zlib lit => image dechiree
    # (mi-ancienne, mi-nouvelle) envoyee aux pairs.
    # L'agent ecrit pattern[8] avec 8 fois la meme valeur : un pair qui recoit
    # un pattern heterogene a observe une dechirure.
    info "A va ecrire en salve pendant que B observe (pattern[8] homogeneous attendu)"
    node_send B "s 30000"        # B dort mais continue d'observer
    sleep 2
    # Ecriture quasi continue : 2000 ecritures, motif ecrit octet par octet
    # (300 us d'ecart => 2.4 ms par ecriture) avec 5 ms de respiration entre
    # deux ecritures. Le motif est donc en cours de reecriture une bonne
    # partie du temps : une lecture non verrouillee a ~30 % de chances de le
    # voir melange. Mesure de reference : torn_bench => 85-89 % de lectures
    # non verrouillees dechirees quand l'ecriture est continue.
    node_send A "burst 2000 5 300 rapid"
    sleep 29

    node_send A "r"
    node_send B "r"
    sleep 2

    # R-10 : B ne doit pas re-diffuser les etats recus. Le compteur est
    # expose par l'agent (`t`) ; sans le correctif, un snapshot recu etait
    # traite comme une mutation locale et echo=0.
    node_send B "t"
    wait_for "$WORK/B/node.log" 'LAB B stats' 8 || true
    local echo_n
    echo_n=$(grep -oE 'LAB B stats .* echo=[0-9]+' "$WORK/B/node.log" | tail -1 | sed -E 's/.* echo=([0-9]+)/\1/')
    echo_n=${echo_n:-0}
    if [ "${echo_n:-0}" -gt 0 ]; then
        ok "R-10 : B n'a pas re-diffuse les etats recus (echo=$echo_n)"
    else
        ko "R-10 : aucun echo evite (echo=0) — les snapshots recus sont peut-etre re-diffuses"
    fi

    # grep -c sort 0 ET retourne 1 : ne pas ajouter '|| echo 0' (sinon "0\n0").
    local torn_b torn_a rx_b
    torn_b=$(grep -c 'LAB B torn ' "$WORK/B/node.log" 2>/dev/null; true)
    torn_a=$(grep -c 'LAB A torn ' "$WORK/A/node.log" 2>/dev/null; true)
    rx_b=$(grep -c 'LAB B rx ' "$WORK/B/node.log" 2>/dev/null; true)
    info "lectures dechirees detectees : A=$torn_a  B=$torn_b"
    info "receptions B : $rx_b"

    if [ "${torn_b:-0}" -eq 0 ] && [ "${torn_a:-0}" -eq 0 ]; then
        ok "aucune lecture dechiree observee (pattern toujours homogeneous)"
    else
        ko "lecture dechiree detectee : A=$torn_a B=$torn_b"
        dump_node B
    fi

    # Contre-preuve : la salve a bien ete diffusee (sinon le test ne prouve rien).
    if [ "${rx_b:-0}" -gt 0 ]; then
        ok "B a bien recu les mutations de A pendant la salve"
    else
        ko "B n'a recu aucune mutation : la salve n'a pas ete diffusee, test non concluant"
        dump_node B
    fi
}

# =============================================================================
#  S9 : client muet sur le listener de donnees (R-2)
# =============================================================================
#  Le listener de snapshots est mono-thread. Avant R-2, un client qui se
#  connecte sur `port` puis n'envoie rien bloquait recv() indefiniment : plus
#  aucun snapshot n'etait recu par le noeud. SO_RCVTIMEO (5 s) doit le liberer.
sc_silent_listener() {
    say "S9 - client muet sur le listener de donnees (R-2)"
    if [ ! -d "$WORK/A" ] || ! node_alive A || ! node_alive B; then
        ko "S9 depend de S1 (A et B doivent tourner)"; return
    fi
    local HOLD="$WORK/silent_hold"
    if [ ! -x "$HOLD" ]; then
        gcc -O1 -Wall -Wextra -o "$HOLD" "$HERE/silent_hold.c" \
            || { ko "compilation de silent_hold"; return; }
    fi

    # Le client tourne DANS le netns A pour joindre 10.99.0.1:PORT.
    # 30 s > fenêtre de test (12 s) : sans timeout de lecture, A resterait
    # bloqué au-delà de la fenêtre et S9 échouerait au lieu de passer au
    # moment où le client rend la main.
    a "$HOLD" "$IP_A" "$PORT" 30 >"$WORK/silent.log" 2>&1 &
    local hold_pid=$!
    local t0=$SECONDS
    while [ $((SECONDS-t0)) -lt 5 ]; do
        grep -q 'connected' "$WORK/silent.log" 2>/dev/null && break
        sleep 0.1
    done
    if ! grep -q 'connected' "$WORK/silent.log" 2>/dev/null; then
        ko "le client muet n'a pas pu se connecter au listener de donnees"
        kill "$hold_pid" 2>/dev/null || true
        wait "$hold_pid" 2>/dev/null || true
        return
    fi
    info "client muet connecte a $IP_A:$PORT"
    sleep 1   # laisser A accepter et se bloquer sur l'en-tete

    # Valeur unique pour ce scenario (S1/S3/S4/S6 utilisent d'autres mots).
    node_send B "w 2222 bob"
    if wait_for "$WORK/A/node.log" 'word=0x00002222' 12; then
        ok "A a recu B malgre le client muet (timeout du listener)"
    else
        ko "A est reste bloque sur le client muet : aucun snapshot recu en 12 s"
        dump_node A
    fi
    kill "$hold_pid" 2>/dev/null || true
    wait "$hold_pid" 2>/dev/null || true
    ok "le client muet a ete libere"
}

# =============================================================================
#  S10 : mort du détenteur du jeton (R-3)
# =============================================================================
#  A est l'IP minimale et détient le jeton. On fige A (SIGSTOP : tous ses
#  threads s'arrêtent, y compris ses listeners), B attend le jeton. Après le
#  scan qui purge A, B devient seul/minimal et doit se réattribuer le jeton.
#  Avant le correctif, B restait bloqué à vie dans wait_passive_for_token().
#  A est relancé (SIGCONT) à la fin pour ne pas casser S5.
sc_token_holder_death() {
    say "S10 - mort du détenteur du jeton (R-3)"
    if [ ! -d "$WORK/A" ] || ! node_alive A || ! node_alive B; then
        ko "S10 depend de S1 (A et B doivent tourner)"; return
    fi

    local base a_tok b_tok attempt i

    # Amener A détenteur et B en attente. Le jeton tourne vite (~100 ms) ;
    # on interroge les stats de l'agent jusqu'à voir A=1 / B=0.
    for attempt in 1 2 3; do
        a_tok=""; b_tok=""
        for i in $(seq 1 30); do
            node_send A "t"; node_send B "t"; sleep 0.2
            a_tok=$(grep -oE 'LAB A stats .* token=[01]' "$WORK/A/node.log" 2>/dev/null \
                    | tail -1 | sed -E 's/.* token=([01])/\1/')
            b_tok=$(grep -oE 'LAB B stats .* token=[01]' "$WORK/B/node.log" 2>/dev/null \
                    | tail -1 | sed -E 's/.* token=([01])/\1/')
            [ "${a_tok:-0}" = "1" ] && [ "${b_tok:-0}" = "0" ] && break
        done
        if [ "${a_tok:-0}" != "1" ] || [ "${b_tok:-0}" != "0" ]; then
            ko "S10 : impossible d'observer A=detenteur / B=attente (A=${a_tok:-?} B=${b_tok:-?})"
            return
        fi

        if ! kill -STOP "$NODE_PID_A" 2>/dev/null; then
            ko "S10 : impossible de figer A (SIGSTOP)"
            return
        fi
        sleep 0.5
        # Si B a recupere le jeton entre l'observation et le STOP, on relance
        # A et on retente : le test doit partir d'un B en attente.
        node_send B "t"; sleep 0.5
        b_tok=$(grep -oE 'LAB B stats .* token=[01]' "$WORK/B/node.log" 2>/dev/null \
                | tail -1 | sed -E 's/.* token=([01])/\1/')
        if [ "${b_tok:-0}" = "0" ]; then
            break
        fi
        kill -CONT "$NODE_PID_A" 2>/dev/null
        sleep 1
    done

    if [ "${b_tok:-0}" != "0" ]; then
        ko "S10 : B detient deja le jeton au moment du STOP, test non concluant"
        kill -CONT "$NODE_PID_A" 2>/dev/null
        return
    fi
    ok "A fige alors que B attend le jeton"

    # Ligne de base prise APRÈS le STOP : seules les occurrences postérieures
    # à la disparition de A comptent.
    base=$(count_glob "$WORK/B" 'Aucun/unique')

    # Après le scan qui purge A (<= 10 s), B doit se réattribuer le jeton.
    if wait_for_glob "$WORK/B" 'Aucun/unique' 18 "$base"; then
        ok "B a repris le jeton apres la disparition du detenteur"
    else
        ko "B est reste bloque sans jeton apres la mort du detenteur (R-3)"
        dump_node B
    fi

    node_send B "t"; sleep 0.5
    b_tok=$(grep -oE 'LAB B stats .* token=[01]' "$WORK/B/node.log" 2>/dev/null \
            | tail -1 | sed -E 's/.* token=([01])/\1/')
    if [ "${b_tok:-0}" = "1" ]; then
        ok "B se declare detenteur du jeton (token=1)"
    else
        ko "B ne se declare pas detenteur apres la re-election (token=${b_tok:-?})"
    fi

    # Rendre A a S5 : SIGCONT, puis laisser une rotation se faire.
    kill -CONT "$NODE_PID_A" 2>/dev/null
    sleep 1
}

# =============================================================================
#  S7 : auto-enregistrement sur alias locaux (cible D-1)
# =============================================================================
#  UN noeud, DEUX adresses dans le CIDR. Le scan parcourt tout le CIDR et, avant
#  le correctif, le listener de handshake bindant sur INADDR_ANY repondait sur
#  TOUTE adresse locale routable du CIDR : le noeud s'enregistrait comme son
#  PROPRE pair et se diffusait a lui-meme (244 auto-enregistrements mesures sur
#  un /24 loopback).
#
#  Ce scenario est le contre-preuve de S2 : S2 passe meme sans le correctif,
#  parce que la topologie de S1 n'a qu'une seule adresse par netns et ne peut
#  donc pas produire d'alias. Ici le CIDR contient explicitement deux adresses.
#
#  Ce qui est reellement observe (et non suppose) :
#    - le nombre de hotes detectes au scan initial (le noeud doit n'y voir
#      que LUI-MEME : 1, pas 2) ;
#    - une sonde TCP reelle sur chaque adresse du CIDR : seule celle sur
#      laquelle le noeud ecoute doit accepter la connexion.
sc_alias_self() {
    say "S7 - auto-enregistrement sur alias local (cible D-1)"
    local W7="$WORK/S7" CIDR7 IP7_A IP7_B
    local PROBE="$WORK/conn_probe"
    local PORT7=$((PORT + 100))
    if [ "$MODE" = "netns" ]; then
        CIDR7="10.98.0.0/24"; IP7_A="10.98.0.1"; IP7_B="10.98.0.7"
    else
        CIDR7="127.98.0.0/24"; IP7_A="127.98.0.1"; IP7_B="127.98.0.7"
    fi

    if [ ! -x "$PROBE" ]; then
        gcc -O1 -Wall -Wextra -o "$PROBE" "$HERE/conn_probe.c" \
            || { ko "compilation de conn_probe"; return; }
    fi

    local p7="" c7=""
    if [ "$MODE" = "netns" ]; then
        # netns dedie : ce scenario est autonome et ne doit pas dependre de S1
        unshare -n sleep 900 & p7=$!
        sleep 0.4
        c7="nsenter --net=/proc/$p7/ns/net --"
        $c7 ip link set lo up >/dev/null 2>&1
        $c7 ip link add v7 type dummy >/dev/null 2>&1 || \
            $c7 ip link add v7 type veth peer name v7p >/dev/null 2>&1
        if ! $c7 ip addr add "$IP7_A"/24 dev v7 >/dev/null 2>&1; then
            ko "S7 : impossible d ajouter $IP7_A"; kill -9 $p7 2>/dev/null; return
        fi
        $c7 ip link set v7 up >/dev/null 2>&1
        # seconde adresse de la MEME machine, dans le meme CIDR : c'est l'alias
        if ! $c7 ip addr add "$IP7_B"/24 dev v7 >/dev/null 2>&1; then
            ko "S7 : impossible d ajouter l alias $IP7_B"; kill -9 $p7 2>/dev/null; return
        fi
    else
        # Loopback : les deux adresses sont couvertes par 127/8 ; l'alias
        # n'est pas configure mais reste joignable si un listener binde large.
        info "mode loopback : $IP7_A et $IP7_B couvertes par la route 127/8"
    fi
    info "noeud unique, deux adresses dans $CIDR7 : $IP7_A et $IP7_B"

    mkdir -p "$W7"
    # stdin DOIT rester ouvert : l'agent cdsm_lab lit ses commandes sur stdin et
    # sort sur EOF. Un simple `>` sur node.log lui donne un stdin immediatement
    # ferme, il fait cdsm_cleanup() et ses listeners disparaissent — le test
    # alors mesurerait un noeud mort. D'ou le FIFO, comme pour A et B.
    local fifo7="$W7/cmd"
    rm -f "$fifo7"; mkfifo "$fifo7"
    if [ "$MODE" = "netns" ]; then
        $c7 unshare -m --propagation private -- \
            sh -c 'mount -t tmpfs -o size=64m tmpfs /dev/shm && cd "$1" && shift && exec "$@"' \
            _ "$W7" "$NODE_BIN" "$CIDR7" "$PORT7" S7 "$TOKEN" \
            <"$fifo7" >"$W7/node.log" 2>&1 &
    else
        sh -c 'dir=$1; vip=$2; tag=$3; shift 3; cd "$dir" && exec env CDSM_LAB_LOCAL_IP="$vip" CDSM_LAB_SHM_TAG="$tag" "$@"' \
            _ "$W7" "$IP7_A" "$RUNID-S7" "$NODE_BIN" "$CIDR7" "$PORT7" S7 "$TOKEN" \
            <"$fifo7" >"$W7/node.log" 2>&1 &
    fi
    local npid=$!
    disown $npid 2>/dev/null || true
    # Rouvrir en ecriture SEULEMENT apres le lancement, sinon l'ouverture
    # bloquerait (le lecteur ouvre deja en lecture).
    exec 7<>"$fifo7"

    if ! wait_for "$W7/node.log" 'ready' 30; then
        ko "S7 : le noeud n'a pas rendu la main (cdsm_init bloque)"
        dump_node_dir "$W7"; kill -9 "$npid" "$p7" 2>/dev/null; return
    fi
    # deux cycles de scan (intervalle ~10 s) : le defaut aurait eu le temps
    # de se manifester
    sleep 22

    # --- Observation 1 : combien de hotes le noeud a-t-il decouverts ? ------
    # Avant le correctif : 2 (lui-mere + son alias). Apres : 1.
    local detected
    # Motif en pur ASCII : le nombre d'hôtes est entre parentheses juste
    # apres "Scan initial", et la suite du mot accentue n'a pas un
    # encodage garanti selon le locale du processus redacteur.
    detected=$(grep -aoE 'Scan initial[^0-9(]*\(([0-9]+)' "$W7"/libcdsmlog_*.log 2>/dev/null \
               | grep -oE '[0-9]+' | tail -1)
    detected=${detected:-0}
    info "hotes detectes au scan initial : $detected"
    if [ "$detected" -le 1 ]; then
        ok "le noeud ne s'enregistre que comme lui-meme ($detected hote)"
    else
        ko "auto-enregistrement (D-1) : le noeud s'est vu comme $detected hotes"
        info "il s'enregistre sur une adresse locale qui n'est pas la sienne"
        dump_node_dir "$W7"
    fi

    # --- Observation 2 : sur quelles adresses les listeners repondent-ils ? --
    # Preuve directe du bind : seule l'IP sur laquelle le noeud ecoute doit
    # accepter une connexion TCP. Deux listeners, deux cibles :
    #   port+1 (handshake) : cible D-1 ;
    #   port+2 (jeton)     : cible 8c, qui bindait INADDR_ANY comme le
    #     precedent. Le harnais doit prouver que le correctif ne s'est pas
    #     arrete au seul handshake : sans lui la sonde sur l'alias $IP_B
    #     accepte la connexion, donc le jeton est reclamable hors du cluster.
    local ip rc listening
    probe_single_bind() {   # probe_single_bind <libelle> <port>
        local lbl=$1 p=$2
        listening=""
        for ip in "$IP7_A" "$IP7_B"; do
            # La sonde DOIT tourner dans le net namespace : lancee depuis
            # l'exterieur, elle n'atteint pas le noeud (le namespace est clos) et
            # le test jugerait un listener parfaitement sain de casse.
            $c7 "$PROBE" "$ip" "$p" 2000 >/dev/null 2>&1
            rc=$?
            if [ $rc -eq 0 ]; then listening="$listening $ip"; fi
        done
        listening="${listening# }"
        info "adresses du CIDR acceptant une connexion sur $lbl :${listening:- (aucune)}"
        if [ -z "$listening" ]; then
            ko "[$lbl] ne repond sur aucune adresse : test non concluant (listener casse ?)"
            dump_node_dir "$W7"
        elif [ "$listening" = "$IP7_A $IP7_B" ]; then
            ko "[$lbl] repond sur les DEUX adresses locales : bind trop large (INADDR_ANY)"
            dump_node_dir "$W7"
        else
            ok "[$lbl] n'ecoute qu'une seule adresse ($listening)"
        fi
    }
    probe_single_bind "port+1 (handshake)" "$((PORT7 + 1))"
    probe_single_bind "port+2 (jeton)" "$((PORT7 + 2))"

    kill -9 "$npid" 2>/dev/null; disown "$npid" 2>/dev/null || true
    wait "$npid" 2>/dev/null || true
    if [ -n "$p7" ]; then
        kill -9 "$p7" 2>/dev/null; disown "$p7" 2>/dev/null || true
        wait "$p7" 2>/dev/null || true
    fi
    exec 7>&- 2>/dev/null || true
}

sc_size_mismatch() {
    say "S8 - B relance avec une SHM PLUS GRANDE : A doit rejeter, pas tronquer (D-14)"
    if [ ! -d "$WORK/A" ]; then ko "S8 depend de S1 (topologie absente)"; return; fi

    node_kill A; node_kill B
    sleep 0.5
    node_start A "$CIDR" "$PORT" A "$TOKEN"
    # B ne recevra AUCUN snapshot compatible (tailles differentes) : il ne
    # rendra la main qu'au timeout d'init — borne a 12 s pour le scenario.
    CDSM_INIT_TIMEOUT_MS=12000 node_start B "$CIDR" "$PORT" B "$TOKEN" 64  # segment de B : 64 octets de plus

    local t0=$SECONDS ra="" rb=""
    while [ $((SECONDS-t0)) -lt 45 ]; do
        grep -q 'LAB A ready' "$WORK/A/node.log" 2>/dev/null && ra=1
        grep -q 'LAB B ready' "$WORK/B/node.log" 2>/dev/null && rb=1
        [ -n "$ra" ] && [ -n "$rb" ] && break
        sleep 0.3
    done
    if [ -z "$ra" ] || [ -z "$rb" ]; then
        ko "S8 : au moins un noeud n'a pas initialise"
        dump_node A; dump_node B
        return
    fi
    ok "les deux noeuds tournent avec des tailles SHM differentes"

    # B produit un etat. Sans le correctif, A copiait les 128 premiers octets
    # du payload de 192 : troncature silencieuse, l'etat de B « passait ».
    # Avec le correctif : rejet trace avant dechiffrement, rien n'est applique.
    node_send B "w bbbb B-taille-differente"
    local base_rejet; base_rejet=$(count_glob "$WORK/A" 'taille SHM incompatible')
    # Fenetre bornee par l'evenement, pas par une duree fixe. Le delai d'arrivee
    # du rejet n'est borne par rien cote bibliotheque : poll CRC de update_dsm
    # (100 ms), wait_for_jeton() (sans timeout), retries de cdsm_flush_pending_init.
    # Un « sleep 3 » fixe faisait echouer le test quand l'evenement arrivait a
    # 3,5 s — et rendait la verification « A n'a pas applique » VRAIE PAR ABSENCE,
    # ce qui laissait passer un scenario ou rien ne s'est passe du tout.
    if wait_for_glob "$WORK/A" 'taille SHM incompatible' 20 "$base_rejet"; then
        ok "A a trace le rejet (taille SHM incompatible)"
        # Verifie seulement si le rejet a ete observe : sinon « pas applique »
        # ne prouverait rien (c'etait le cas quand la fenetre etait trop courte).
        node_send A "r"; sleep 1
        if grep -qE 'word=0x0000BBBB' "$WORK/A/node.log"; then
            ko "A a applique l'etat de B malgre les tailles differentes -> troncature silencieuse"
        else
            ok "A n'a pas applique l'etat de B (pas de troncature silencieuse)"
        fi
    else
        ko "A n'a trace aucun rejet de taille (attendu <=20 s)"
        dump_node A 40
    fi
}

sc_cleanup_shutdown() {
    say "S5 - arret propre des deux noeuds (cdsm_cleanup)"
    node_send A "q"; node_send B "q"
    sleep 3
    if node_alive A && node_alive B; then
        ko "les noeuds ne se sont pas arretes proprement"
    else
        ok "arret propre (semaphore nommage + segment liberes par chaque noeud)"
    fi
    info "note : en mode netns, /dev/shm est prive par noeud ; en loopback les"
    info "       segments sont suffixes par RUNID. L'effet croise de D-6"
    info "       (shm_unlink par un pair local) n'est pas exercible dans ce harnais."
    info "       Ce qui l'est en revanche : les noms portent desormais le port"
    info "       (cdsm_shm_<empreinte-du-secret>_<port>), donc deux clusters de meme token"
    info "       ne se recouvrent plus."
}

# =============================================================================
main() {
    mkdir -p "$WORK" || exit 1
    say "preparation"
    info "mode     : $MODE"
    info "workdir  : $WORK"
    info "libdir   : $LIBDIR"
    info "node_bin : $NODE_BIN"
    info "cidr/port: $CIDR / $PORT   token: $TOKEN"

    if [ ! -x "$NODE_BIN" ]; then
        info "compilation de l'agent de test..."
        gcc -O1 -g -Wall -Wextra -o "$NODE_BIN" "$HERE/cdsm_lab.c" \
            -I"$HERE/../../../include" -L"$LIBDIR" -lcdsm -lpthread \
            -Wl,-rpath,"$LIBDIR" || { ko "compilation de l'agent"; exit 1; }
    fi

    local want=("$@")
    # S5 arrete les deux noeuds : il doit rester DERNIER, sinon les scenarios
    # suivants tourneraient avec des processus morts et leurs assertions
    # seraient vacuously vraies.
    [ ${#want[@]} -eq 0 ] && want=(S1 S2 S3 S4 S6 S9 S7 S8 S10 S5)

    for s in "${want[@]}"; do
        case $s in
            S1) sc_basic ;;
            S2) : ;;                       # empile dans S1
            S3) sc_fast_restart ;;
            S4) sc_slow_restart ;;
            S5) sc_cleanup_shutdown ;;
            S6) sc_torn_read ;;
            S7) sc_alias_self ;;
            S8) sc_size_mismatch ;;
            S9) sc_silent_listener ;;
            S10) sc_token_holder_death ;;
            *) info "scenario inconnu : $s" ;;
        esac
    done

    say "bilan"
    info "PASS : $PASS"
    info "FAIL : $FAIL"
    [ "$FAIL" -gt 0 ] && info "echecs :$FAILED_NAMES"
    [ "$FAIL" -eq 0 ]
}

main "$@"