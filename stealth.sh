#!/usr/bin/env bash
# ghostbox.sh - drop-box fingerprint control for red-team engagements
#
# Commands:
#   apply      apply a profile or preset (default)
#   revert     restore the box from the active engagement manifest
#   status     show current state (--json for wrappers)
#   check      preflight the environment without changing anything
#   profiles   list built-in profiles and what they spoof
#   preset     save|load|show|list|delete reusable engagement presets
#   history    list past engagements
#   menu       interactive menu (default with no args)
#
# Apply options:
#   -p, --profile NAME     windows | mac | linux | generic | custom
#       --preset NAME      load a saved preset first (flags still override)
#   -i, --iface IFACE      interface (default: autodetect)
#   -m, --mac MAC          explicit MAC, or 'random' (default: per profile)
#       --oui XX:XX:XX     pin the vendor prefix
#   -H, --hostname NAME    explicit hostname, or 'auto'
#       --ttl N            override TTL
#       --ts on|off        override TCP timestamps
#       --dhcp / --no-dhcp override DHCP fingerprinting
#       --tunnel / --no-tunnel
#       --vps HOST --vps-user U --vps-port P --rport P --lport P --key PATH
#       --seed N           deterministic MAC/hostname generation
#       --engagement NAME  label for the manifest
#       --no-persist       do not install systemd units (one-shot)
#       --dry-run          print the plan, change nothing
#       --force            layer onto an active engagement
#
# Global: -y/--yes  -q/--quiet  -v/--verbose  -h/--help
#
# Exit codes: 0 ok  1 error  2 usage  3 preflight failed  4 engagement conflict

set -Eeuo pipefail
IFS=$'\n\t'
umask 077

readonly PROG=${0##*/}
readonly STATE_ROOT=/var/lib/ghostbox
readonly PRESET_DIR=/etc/ghostbox/presets
readonly CURRENT_FILE=$STATE_ROOT/current
readonly MAC_UNIT=/etc/systemd/system/ghostbox-mac.service
readonly TUNNEL_UNIT=/etc/systemd/system/stealth-tunnel.service
readonly SYSCTL_FILE=/etc/sysctl.d/90-stealth.conf
readonly LOG_FILE=/var/log/ghostbox.log
readonly LOCK_FILE=/run/ghostbox.lock

readonly OUI_APPLE="00:1b:63 3c:07:54 a4:83:e7 f0:18:98 8c:85:90 bc:92:6b d0:81:7a 00:23:df"
readonly OUI_WINDOWS="00:14:22 3c:d9:2b 00:59:07 1c:39:47 2c:56:dc 44:37:e6 70:5a:0f"
readonly OUI_LINUX="d4:be:d9 a0:48:1c e8:6a:64 3c:52:82 54:ee:75"

readonly PRL_WINDOWS="1,3,6,15,31,33,43,44,46,47,119,121,249,252"
readonly PRL_MACOS="1,3,6,15,119,95,252,44,46"
readonly PRL_LINUX="1,3,6,12,15,28,42"

CMD=menu
YES=0
QUIET=0
VERBOSE=0
DRY=0
FORCE=0
PERSIST=1
ENGAGEMENT=''
PROFILE=${PROFILE-}
PRESET=${PRESET-}
IFACE=${IFACE-}
MAC=${MAC-}
OUI=${OUI-}
HOST=${HOST-}
TTL_OVERRIDE=${TTL_OVERRIDE-}
TS_OVERRIDE=${TS_OVERRIDE-}
SPOOF_DHCP=${SPOOF_DHCP-}
SETUP_SSH=${SETUP_SSH-}
VPS_HOST=${VPS_HOST-}
VPS_USER=${VPS_USER-}
VPS_PORT=${VPS_PORT-}
RPORT=${RPORT-}
LPORT=${LPORT-}
SSH_KEY=${SSH_KEY-}
SEED=${SEED-}
REVERT_ID=${REVERT_ID-}

# ---------------------------------------------------------------- output ----
_log() { [[ -n ${LOG_FILE:-} ]] && printf '%s [%s] %s\n' "$(date -Is)" "$1" "$2" >>"$LOG_FILE" 2>/dev/null || true; }
say()  { (( QUIET )) || printf '%s\n' "$*"; _log info "$*"; }
ok()   { (( QUIET )) || printf '      ok: %s\n' "$*"; _log ok "$*"; }
note() { (( QUIET )) || printf '      %s\n' "$*"; }
warn() { printf 'WARN: %s\n' "$*" >&2; _log warn "$*"; }
dbg()  { (( VERBOSE )) && printf 'debug: %s\n' "$*" >&2; _log debug "$*" || true; }

die()      { printf 'ERROR: %s\n' "$*" >&2; _log err "$*"; exit 1; }
die_usage() { printf 'ERROR: %s (try --help)\n' "$*" >&2; exit 2; }
die_pre()  { printf 'PREFLIGHT: %s\n' "$*" >&2; exit 3; }

trap 'printf "ERROR: %s failed at line %s\n" "${BASH_SOURCE[0]}" "$LINENO" >&2' ERR
trap 'printf "\n"; exit 130' INT TERM

usage() { sed -n '2,42p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

# --------------------------------------------------------------- helpers ----
ask() {
    local var=$1 msg=$2 def=${3-} in=''
    (( QUIET )) || printf '%s' "$msg" >&2
    if IFS= read -r in; then :; else printf '\n' >&2; in=$def; fi
    [[ -z $in ]] && in=$def
    printf -v "$var" '%s' "$in"
}

confirm() {
    (( YES )) && return 0
    local a
    ask a "$1 [y/N]: " N
    [[ ${a,,} == y* ]]
}

upper() { printf '%s' "${1^^}"; }

require_root() { [[ ${EUID:-$(id -u)} -eq 0 ]] || die "must run as root: sudo $PROG"; }
need() { command -v "$1" >/dev/null 2>&1; }

default_iface() {
    ip -4 route show default 2>/dev/null |
        awk '{ for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit } }'
}

valid_iface()  { ip link show dev "$1" >/dev/null 2>&1; }
get_mac()      { cat "/sys/class/net/$1/address"; }
valid_mac()    { [[ ${1-} =~ ^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$ ]]; }
valid_oui()    { [[ ${1-} =~ ^[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}$ ]]; }
mac_is_unicast() { local f=${1%%:*}; (( (0x$f & 0x01) == 0 )); }
valid_port()   { [[ ${1-} =~ ^[0-9]+$ ]] && (( 1 <= $1 && $1 <= 65535 )); }
valid_label()  { [[ ${1-} =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]]; }

valid_hostname() {
    local h=$1
    (( ${#h} >= 1 && ${#h} <= 253 )) || return 1
    [[ $h =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$ ]]
}

pick_from() {
    local IFS=$' \t\n'
    local -a a=($1)
    printf '%s' "${a[$(( RANDOM % ${#a[@]} ))]}"
}

seed_rng() {
    if [[ -n $SEED ]]; then
        [[ $SEED =~ ^[0-9]+$ ]] || die_usage "seed must be numeric"
        RANDOM=$SEED
        dbg "rng seeded with $SEED"
    fi
}

rand_bytes3() { printf '%02x:%02x:%02x' $(( RANDOM & 0xff )) $(( RANDOM & 0xff )) $(( RANDOM & 0xff )); }

random_la_mac() {
    printf '%02x:%s' $(( (RANDOM & 0xfc) | 0x02 )) "$(rand_bytes3)"
}

# -------------------------------------------------------------- profiles ----
profile_get() {
    case $1:$2 in
        windows:ttl)     printf '128' ;;
        windows:ts)      printf '0' ;;
        windows:dhcp)    printf 'windows' ;;
        windows:ouis)    printf '%s' "$OUI_WINDOWS" ;;
        windows:hosts)   printf 'DESKTOP-%04X' $(( RANDOM & 0xffff )) ;;
        mac:ttl)         printf '64' ;;
        mac:ts)          printf '1' ;;
        mac:dhcp)        printf 'macos' ;;
        mac:ouis)        printf '%s' "$OUI_APPLE" ;;
        mac:hosts)       pick_from 'MacBook-Pro.local MacBook-Air.local Mac-mini.local iMac.local' ;;
        linux:ttl)       printf '64' ;;
        linux:ts)        printf '1' ;;
        linux:dhcp)      printf 'linux' ;;
        linux:ouis)      printf '%s' "$OUI_LINUX" ;;
        linux:hosts)     printf 'ubuntu-%04x' $(( RANDOM & 0xffff )) ;;
        generic:ttl)     printf '64' ;;
        generic:ts)      printf '0' ;;
        generic:dhcp)    printf 'stock' ;;
        generic:ouis)    printf '' ;;
        generic:hosts)   printf 'host-%04x' $(( RANDOM & 0xffff )) ;;
        *)               return 1 ;;
    esac
}

profile_list() {
    cat <<'EOF'
Built-in profiles:

  windows   MSFT 5.0 vendor class, full Windows parameter request list,
            TTL 128, timestamps off, DESKTOP-XXXX name, consumer PC OUI.

  mac       Apple OUI, Apple parameter request list (incl. LDAP/WPAD),
            TTL 64, timestamps on, MacBook-Pro.local style name.
            Fingerprint-level only: TCP option ordering stays Linux.

  linux     Stock-ish Linux client: real laptop vendor OUI, Linux PRL,
            TTL 64, timestamps on, ubuntu-xxxx name.

  generic   No vendor class, stock dhcpcd, TTL 64, host-xxxx name.
            Use when you want to blend as an appliance.

  custom    Everything from flags, nothing implied.
EOF
}

resolve_profile() {
    local p=${PROFILE:-windows}
    [[ $p == custom ]] || profile_get "$p" ttl >/dev/null || die_usage "unknown profile: $p"
    PROFILE=$p
}

# ------------------------------------------------------------ network ops ----
set_mac() {
    local iface=$1 mac=$2 cur
    if (( DRY )); then note "would set $iface to $mac"; return 0; fi
    ip link set dev "$iface" down
    if ! ip link set dev "$iface" address "$mac"; then
        ip link set dev "$iface" up || true
        return 1
    fi
    ip link set dev "$iface" up
    sleep 0.3
    cur=$(get_mac "$iface")
    [[ ${cur,,} == "${mac,,}" ]]
}

dhcp_backend() {
    local svc
    for svc in dhcpcd NetworkManager systemd-networkd networking; do
        systemctl is-active --quiet "$svc" 2>/dev/null && { printf '%s\n' "$svc"; return 0; }
    done
    printf 'none\n'
}

renew_lease() {
    local iface=$1 be
    (( DRY )) && { note "would renew DHCP lease on $iface"; return 0; }
    be=$(dhcp_backend)
    case $be in
        dhcpcd)           systemctl restart dhcpcd 2>/dev/null || true ;;
        NetworkManager)   systemctl restart NetworkManager 2>/dev/null || true ;;
        systemd-networkd) networkctl reconfigure "$iface" 2>/dev/null ||
                          systemctl restart systemd-networkd 2>/dev/null || true ;;
        networking)       ifdown "$iface" 2>/dev/null || true
                          ifup "$iface" 2>/dev/null || true ;;
    esac
}

update_hosts() {
    local h=$1 alias='' tmp
    [[ $h == *.local ]] && alias=${h%.local}
    tmp=$(mktemp)
    awk -v h="$h" -v a="$alias" '
        /^127\.0\.1\.1[ \t]/ {
            if (!done) { printf "127.0.1.1\t%s", h; if (a != "") printf "\t%s", a; printf "\n"; done = 1 }
            next
        }
        { print }
        END { if (!done) { printf "127.0.1.1\t%s", h; if (a != "") printf "\t%s", a; printf "\n" } }
    ' /etc/hosts >"$tmp"
    cat "$tmp" >/etc/hosts
    rm -f "$tmp"
}

set_hostname() {
    local h=$1
    if (( DRY )); then note "would set hostname to $h"; return 0; fi
    if need hostnamectl; then hostnamectl set-hostname "$h"; else
        printf '%s\n' "$h" >/etc/hostname
        hostname "$h"
    fi
    update_hosts "$h"
    [[ $(hostname) == "$h" ]]
}

# ----------------------------------------------------------- engagement ----
new_engagement_id() {
    printf '%s-%04x' "$(date -u +%Y%m%dT%H%M%SZ)" $(( RANDOM & 0xffff ))
}

current_id() { cat "$CURRENT_FILE" 2>/dev/null || true; }
eng_dir()    { printf '%s/engagements/%s' "$STATE_ROOT" "$1"; }
manifest_get() { local d; d=$(eng_dir "$1"); [[ -f $d/manifest.env ]] && ( . "$d/manifest.env" 2>/dev/null; eval "printf '%s' \"\${$2-}\"" ) || true; }

open_engagement() {
    local id
    id=$(current_id)
    if [[ -n $id ]]; then
        (( FORCE )) || die "engagement $id is active (use --force to layer, or revert first)" 4
        ENG_ID=$id
        dbg "layering onto engagement $ENG_ID"
    else
        ENG_ID=$(new_engagement_id)
        [[ -n $ENGAGEMENT ]] && valid_label "$ENGAGEMENT" && ENG_ID="${ENG_ID}-${ENGAGEMENT}"
        install -d -m 0700 "$(eng_dir "$ENG_ID")"
        printf '%s\n' "$ENG_ID" >"$CURRENT_FILE"
        dbg "opened engagement $ENG_ID"
    fi
    ENG_PATH=$(eng_dir "$ENG_ID")
}

capture_originals() {
    install -d -m 0700 "$STATE_ROOT/engagements"
    [[ -f $ENG_PATH/original_iface ]] && return 0
    printf '%s\n' "$IFACE"  >"$ENG_PATH/original_iface"
    get_mac "$IFACE"        >"$ENG_PATH/original_mac"
    hostname                >"$ENG_PATH/original_hostname"
    cp -a /etc/hosts "$ENG_PATH/hosts.bak"
    [[ -f /etc/dhcpcd.conf ]] && cp -a /etc/dhcpcd.conf "$ENG_PATH/dhcpcd.conf.bak"
    chmod 0600 "$ENG_PATH"/*.bak "$ENG_PATH"/original_* 2>/dev/null || true
    return 0
}

write_manifest() {
    (( DRY )) && return 0
    {
        printf 'ENG_ID=%q\n'          "$ENG_ID"
        printf 'ENGAGEMENT=%q\n'      "$ENGAGEMENT"
        printf 'APPLIED_AT=%q\n'      "$(date -Is)"
        printf 'OPERATOR=%q\n'        "${SUDO_USER:-root}"
        printf 'PROFILE=%q\n'         "$PROFILE"
        printf 'PRESET=%q\n'          "$PRESET"
        printf 'IFACE=%q\n'           "$IFACE"
        printf 'MAC=%q\n'             "$MAC"
        printf 'HOSTNAME=%q\n'        "$HOST"
        printf 'TTL=%q\n'             "$TTL_EFF"
        printf 'TIMESTAMPS=%q\n'      "$TS_EFF"
        printf 'DHCP=%q\n'            "$DHCP_KIND"
        printf 'TUNNEL=%q\n'          "$SETUP_SSH"
        printf 'VPS_HOST=%q\n'        "$VPS_HOST"
        printf 'VPS_USER=%q\n'        "$VPS_USER"
        printf 'VPS_PORT=%q\n'        "$VPS_PORT"
        printf 'RPORT=%q\n'           "$RPORT"
        printf 'LPORT=%q\n'           "$LPORT"
        printf 'SSH_KEY=%q\n'         "$SSH_KEY"
        printf 'SEED=%q\n'            "$SEED"
        printf 'PERSIST=%q\n'         "$PERSIST"
    } >"$ENG_PATH/manifest.env"
    chmod 0600 "$ENG_PATH/manifest.env"
}

# --------------------------------------------------------------- appliers ----
apply_mac() {
    local mac=$1 ip_bin
    say "MAC $IFACE -> $mac"
    if ! set_mac "$IFACE" "$mac"; then
        warn "kernel refused MAC change (got $(get_mac "$IFACE" 2>/dev/null || printf n/a))"
        return 1
    fi
    (( DRY )) && return 0
    ok "active: $(get_mac "$IFACE")"
    (( PERSIST )) || { note "not persisted (--no-persist)"; return 0; }
    ip_bin=$(command -v ip)
    install -m 0644 /dev/stdin "$MAC_UNIT" <<EOF
[Unit]
Description=ghostbox stealth MAC
ConditionPathExists=/sys/class/net/$IFACE
After=local-fs.target
Before=network-pre.target network.target dhcpcd.service NetworkManager.service networking.service systemd-networkd.service
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=-$ip_bin link set dev $IFACE down
ExecStart=$ip_bin link set dev $IFACE address $mac
ExecStart=-$ip_bin link set dev $IFACE up

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now ghostbox-mac.service >/dev/null 2>&1 || warn "could not enable ghostbox-mac"
    ok "persisted via systemd"
}

apply_hostname() {
    say "Hostname -> $1"
    if ! set_hostname "$1"; then warn "hostname did not take effect"; return 1; fi
    (( DRY )) || ok "active: $(hostname)"
}

apply_sysctl() {
    say "sysctl: TTL=$TTL_EFF timestamps=$TS_EFF"
    if (( DRY )); then note "would write $SYSCTL_FILE"; return 0; fi
    {
        printf '# ghostbox: managed, do not edit by hand\n'
        printf 'net.ipv4.ip_default_ttl = %s\n' "$TTL_EFF"
        printf 'net.ipv4.tcp_timestamps = %s\n' "$TS_EFF"
    } >"$SYSCTL_FILE"
    chmod 0644 "$SYSCTL_FILE"
    sysctl -q -p "$SYSCTL_FILE" 2>/dev/null || warn "some sysctl keys rejected"
    ok "TTL=$(sysctl -n net.ipv4.ip_default_ttl 2>/dev/null) ts=$(sysctl -n net.ipv4.tcp_timestamps 2>/dev/null)"
}

strip_dhcp_block() {
    local f=$1 tmp
    [[ -f $f ]] || return 0
    grep -q '^# >>> ghostbox:dhcp >>>' "$f" || return 0
    tmp=$(mktemp)
    awk '
        /^# >>> ghostbox:dhcp >>>/ { skip = 1; next }
        /^# <<< ghostbox:dhcp <<</ { skip = 0; next }
        !skip
    ' "$f" >"$tmp"
    cat "$tmp" >"$f"
    rm -f "$tmp"
}

apply_dhcp() {
    local kind=$1
    [[ $kind == stock ]] && { say "DHCP: stock dhcpcd"; strip_dhcp_block /etc/dhcpcd.conf 2>/dev/null; return 0; }
    [[ -f /etc/dhcpcd.conf ]] || { warn "/etc/dhcpcd.conf absent, DHCP fingerprint skipped"; return 0; }
    say "DHCP fingerprint: $kind"
    if (( DRY )); then note "would append $kind block to /etc/dhcpcd.conf"; return 0; fi
    strip_dhcp_block /etc/dhcpcd.conf
    {
        printf '\n# >>> ghostbox:dhcp >>>\n'
        printf 'nohook hostname\n'
        case $kind in
            windows) printf 'vendorclassid "MSFT 5.0"\n'
                     printf 'option param_req_list %s\n' "$PRL_WINDOWS" ;;
            macos)   printf 'option param_req_list %s\n' "$PRL_MACOS" ;;
            linux)   printf 'option param_req_list %s\n' "$PRL_LINUX" ;;
        esac
        printf 'hostname "%s"\n' "${HOST%%.local}"
        printf '# <<< ghostbox:dhcp <<<\n'
    } >>/etc/dhcpcd.conf
    systemctl restart dhcpcd 2>/dev/null || warn "dhcpcd restart failed"
    ok "written to /etc/dhcpcd.conf"
}

apply_tunnel() {
    local autossh_bin key
    autossh_bin=$(command -v autossh) || die "autossh missing (apt-get install -y autossh)"
    key=${SSH_KEY:-$HOME/.ssh/id_ed25519}
    [[ -r $key ]] || die "SSH key unreadable: $key"
    say "Tunnel $VPS_HOST:$RPORT -> 127.0.0.1:$LPORT"
    if (( DRY )); then note "would install $TUNNEL_UNIT"; return 0; fi
    install -m 0644 /dev/stdin "$TUNNEL_UNIT" <<EOF
[Unit]
Description=ghostbox reverse SSH tunnel
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
Environment=AUTOSSH_GATETIME=0
Environment=AUTOSSH_PORT=0
ExecStart=$autossh_bin -M 0 -N -T \\
    -o BatchMode=yes -o IdentitiesOnly=yes -o PasswordAuthentication=no \\
    -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/root/.ssh/known_hosts \\
    -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o TCPKeepAlive=yes \\
    -o ConnectTimeout=10 -o ExitOnForwardFailure=yes -o LogLevel=ERROR \\
    -i $key -p $VPS_PORT -R ${RPORT}:127.0.0.1:${LPORT} ${VPS_USER}@${VPS_HOST}
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now stealth-tunnel.service >/dev/null 2>&1 || true
    local i
    for i in $(seq 1 15); do
        systemctl is-active --quiet stealth-tunnel.service && { ok "tunnel running"; return 0; }
        sleep 1
    done
    warn "tunnel not active after 15s"
    return 1
}

# ---------------------------------------------------------------- status ----
do_status() {
    local iface=${IFACE:-$(manifest_get "$(current_id)" IFACE)}
    iface=${iface:-$(default_iface)}
    local id; id=$(current_id)

    if (( JSON )); then
        printf '{"engagement":"%s","profile":"%s","iface":"%s","mac":"%s","hostname":"%s","ttl":%s,"timestamps":%s,"dhcp":"%s","persist":"%s","tunnel":"%s"}\n' \
            "$id" "$(manifest_get "$id" PROFILE)" "$iface" \
            "$(get_mac "$iface" 2>/dev/null || printf '')" "$(hostname)" \
            "$(sysctl -n net.ipv4.ip_default_ttl 2>/dev/null || printf null)" \
            "$(sysctl -n net.ipv4.tcp_timestamps 2>/dev/null || printf null)" \
            "$(manifest_get "$id" DHCP)" \
            "$(systemctl is-enabled --quiet ghostbox-mac.service 2>/dev/null && printf yes || printf no)" \
            "$(systemctl is-enabled --quiet stealth-tunnel.service 2>/dev/null && printf enabled || printf none)"
        return 0
    fi

    printf '\n=========================================\n  STATUS\n=========================================\n'
    printf '  Engagement:  %s\n' "${id:-none}"
    printf '  Profile:     %s\n' "$(manifest_get "$id" PROFILE)"
    printf '  Interface:   %s\n' "${iface:-unknown}"
    [[ -n $iface ]] && printf '  MAC:         %s\n' "$(get_mac "$iface" 2>/dev/null || printf n/a)"
    printf '  Hostname:    %s\n' "$(hostname)"
    printf '  TTL:         %s\n' "$(sysctl -n net.ipv4.ip_default_ttl 2>/dev/null || printf n/a)"
    printf '  Timestamps:  %s\n' "$(sysctl -n net.ipv4.tcp_timestamps 2>/dev/null || printf n/a)"
    printf '  MAC persist: %s\n' "$(systemctl is-enabled --quiet ghostbox-mac.service 2>/dev/null && printf yes || printf no)"
    printf '  Tunnel:      %s\n' "$(systemctl is-enabled --quiet stealth-tunnel.service 2>/dev/null && printf enabled || printf none)"
    if [[ -n $id ]]; then
        printf '  Original:    %s / %s\n' \
            "$(cat "$(eng_dir "$id")/original_mac" 2>/dev/null || printf n/a)" \
            "$(cat "$(eng_dir "$id")/original_hostname" 2>/dev/null || printf n/a)"
    fi
    printf '\n'
}

# --------------------------------------------------------------- preflight ----
do_check() {
    local fail=0
    say "preflight"
    [[ ${EUID:-$(id -u)} -eq 0 ]] || { warn "not root"; fail=1; }
    for t in ip sysctl systemctl flock hostname; do need "$t" || { warn "missing: $t"; fail=1; }; done
    need tcpdump || warn "tcpdump absent (optional, used for verification)"
    [[ -w /etc/hosts ]] || { warn "/etc/hosts not writable"; fail=1; }
    [[ -d /run/systemd/system ]] || { warn "systemd not running"; fail=1; }
    local iface=${IFACE:-$(default_iface)}
    [[ -n $iface ]] && valid_iface "$iface" || { warn "no usable interface (${iface:-none})"; fail=1; }
    case ${PROFILE:-windows} in
        windows|mac|linux) [[ -f /etc/dhcpcd.conf ]] || warn "dhcpcd.conf absent, DHCP spoof will be skipped" ;;
    esac
    if [[ ${SETUP_SSH:-N} == Y ]]; then
        need autossh || { warn "autossh missing"; fail=1; }
        [[ -r ${SSH_KEY:-$HOME/.ssh/id_ed25519} ]] || { warn "SSH key unreadable"; fail=1; }
    fi
    local id; id=$(current_id)
    [[ -n $id ]] && (( FORCE )) || [[ -n $id ]] && warn "engagement $id active (use --force)"
    (( fail )) && die_pre "one or more checks failed"
    say "all checks passed"
}

# ------------------------------------------------------------------ setup ----
resolve_intent() {
    [[ -n $IFACE ]] || IFACE=$(default_iface)
    [[ -n $IFACE ]] || die "no default interface, pass --iface"
    valid_iface "$IFACE" || die "no such interface: $IFACE"

    resolve_profile

    if [[ $PROFILE != custom ]]; then
        [[ -n $TTL_OVERRIDE ]] || TTL_OVERRIDE=$(profile_get "$PROFILE" ttl)
        [[ -n $TS_OVERRIDE ]]  || TS_OVERRIDE=$(profile_get "$PROFILE" ts)
        [[ -n $SPOOF_DHCP ]]   || SPOOF_DHCP=Y
        [[ -n $OUI ]]          || OUI=''
    fi

    case ${SPOOF_DHCP,,} in
        y|yes|1) DHCP_KIND=$( [[ $PROFILE == custom ]] && printf stock || profile_get "$PROFILE" dhcp ) ;;
        *)       DHCP_KIND=off ;;
    esac
    [[ $DHCP_KIND == off ]] || [[ -f /etc/dhcpcd.conf ]] || warn "no dhcpcd.conf, DHCP spoof will no-op"

    if [[ -z $MAC ]]; then
        if [[ -n $OUI ]]; then
            valid_oui "$OUI" || die_usage "invalid OUI: $OUI"
            MAC="$OUI:$(rand_bytes3)"
        elif [[ $PROFILE == custom || $PROFILE == generic ]]; then
            MAC=$(random_la_mac)
        else
            OUI=$(pick_from "$(profile_get "$PROFILE" ouis)")
            MAC="$OUI:$(rand_bytes3)"
        fi
    fi
    [[ ${MAC,,} == random ]] && MAC=$(random_la_mac)
    valid_mac "$MAC" || die_usage "invalid MAC: $MAC"
    mac_is_unicast "$MAC" || warn "$MAC is multicast"

    if [[ -z $HOST || $HOST == auto ]]; then
        if [[ $PROFILE == custom ]]; then HOST="host-$(printf '%04x' $(( RANDOM & 0xffff )))"
        else HOST=$(profile_get "$PROFILE" hosts); fi
    fi
    valid_hostname "$HOST" || die_usage "invalid hostname: $HOST"

    [[ -n $TTL_OVERRIDE ]] || TTL_OVERRIDE=64
    [[ $TTL_OVERRIDE =~ ^[0-9]+$ ]] && (( TTL_OVERRIDE >= 1 && TTL_OVERRIDE <= 255 )) || die_usage "bad TTL"
    TTL_EFF=$TTL_OVERRIDE

    case ${TS_OVERRIDE,,} in
        on|1|yes) TS_EFF=1 ;;
        off|0|no) TS_EFF=0 ;;
        *) die_usage "bad --ts value: $TS_OVERRIDE" ;;
    esac

    [[ -n $SETUP_SSH ]] || SETUP_SSH=N
    if [[ ${SETUP_SSH^^} == Y* ]]; then
        SETUP_SSH=Y
        [[ -n $VPS_HOST ]] || ask VPS_HOST "  VPS address: " ""
        [[ -n $VPS_HOST ]] || die "VPS address required"
        [[ -n $VPS_USER ]] || ask VPS_USER "  VPS user: " ""
        [[ -n $VPS_USER ]] || die "VPS user required"
        [[ -n $VPS_PORT ]] || VPS_PORT=22
        [[ -n $RPORT ]]    || RPORT=4444
        [[ -n $LPORT ]]    || LPORT=4444
        [[ -n $SSH_KEY ]]  || SSH_KEY=/root/.ssh/id_ed25519
        valid_port "$VPS_PORT" || die_usage "bad VPS port"
        valid_port "$RPORT"    || die_usage "bad remote port"
        valid_port "$LPORT"    || die_usage "bad local port"
    else
        SETUP_SSH=N
    fi
}

print_plan() {
    say "-----------------------------------------"
    say "  PLAN${DRY:+ (dry run)}"
    say "-----------------------------------------"
    note "profile:    $PROFILE"
    note "interface:  $IFACE"
    note "MAC:        $MAC"
    note "hostname:   $HOST"
    note "TTL:        $TTL_EFF   timestamps: $TS_EFF"
    note "DHCP:       $DHCP_KIND"
    note "persist:    $(( PERSIST ))   tunnel: $SETUP_SSH"
    [[ $SETUP_SSH == Y ]] && note "tunnel:     $VPS_USER@$VPS_HOST:$VPS_PORT -R $RPORT:$LPORT"
    say ""
}

run_apply() {
    resolve_intent
    print_plan
    [[ -n ${SSH_CONNECTION:-} ]] && warn "on SSH: the link drops when $IFACE goes down"
    confirm "Apply?" || return 0

    open_engagement
    capture_originals
    write_manifest

    local step=1 total=3
    [[ $SPOOF_DHCP != off ]] && (( total++ ))
    [[ $SETUP_SSH == Y ]] && (( total++ ))

    say "[$step/$total] MAC";      apply_mac "$MAC" || warn "MAC change incomplete"; (( step++ ))
    say "[$step/$total] Hostname"; apply_hostname "$HOST" || warn "hostname incomplete"; (( step++ ))
    say "[$step/$total] sysctl";   apply_sysctl; (( step++ ))
    if [[ $SPOOF_DHCP != off ]]; then say "[$step/$total] DHCP"; apply_dhcp "$DHCP_KIND"; (( step++ )); fi
    if [[ $SETUP_SSH == Y ]]; then say "[$step/$total] Tunnel"; apply_tunnel || true; (( step++ )); fi

    renew_lease "$IFACE"
    say ""
    do_status
}

# ----------------------------------------------------------------- revert ----
do_revert() {
    local id=${REVERT_ID:-$(current_id)}
    [[ -n $id ]] || die "no active engagement"
    local d; d=$(eng_dir "$id")
    [[ -d $d ]] || die "engagement dir missing: $d"
    confirm "Revert engagement $id?" || return 0

    local iface; iface=$(cat "$d/original_iface" 2>/dev/null || printf '%s' "$IFACE")
    say "Reverting $id"

    if need systemctl; then
        systemctl disable --now ghostbox-mac.service 2>/dev/null || true
        systemctl disable --now stealth-tunnel.service 2>/dev/null || true
        rm -f "$MAC_UNIT" "$TUNNEL_UNIT"
        systemctl daemon-reload 2>/dev/null || true
    fi
    ok "services removed"

    if [[ -f $d/original_mac && -n $iface ]] && valid_iface "$iface"; then
        set_mac "$iface" "$(cat "$d/original_mac")" && ok "MAC restored" || warn "MAC restore failed"
    fi
    if [[ -f $d/original_hostname ]]; then
        set_hostname "$(cat "$d/original_hostname")" && ok "hostname restored" || warn "hostname restore failed"
    fi
    [[ -f $d/hosts.bak ]] && { cat "$d/hosts.bak" >/etc/hosts; ok "/etc/hosts restored"; }

    rm -f "$SYSCTL_FILE"
    sysctl --system >/dev/null 2>&1 || true
    ok "sysctl defaults restored"

    if [[ -f $d/dhcpcd.conf.bak ]]; then
        cat "$d/dhcpcd.conf.bak" >/etc/dhcpcd.conf
        ok "dhcpcd.conf restored"
    else
        strip_dhcp_block /etc/dhcpcd.conf
    fi
    systemctl restart dhcpcd 2>/dev/null || true

    renew_lease "$iface"
    mv "$d" "$d.reverted" 2>/dev/null || true
    rm -f "$CURRENT_FILE"
    ok "engagement $id archived"
}

# ---------------------------------------------------------------- presets ----
preset_path() { printf '%s/%s.env' "$PRESET_DIR" "$1"; }

do_preset() {
    local action=${1-} name=${2-}
    install -d -m 0700 "$PRESET_DIR"
    case $action in
        save)
            valid_label "$name" || die_usage "invalid preset name"
            resolve_intent
            {
                printf 'PROFILE=%q\n'    "$PROFILE"
                printf 'MAC=%q\n'        "$MAC"
                printf 'HOST=%q\n'       "$HOST"
                printf 'TTL_OVERRIDE=%q\n' "$TTL_EFF"
                printf 'TS_OVERRIDE=%q\n'  "$TS_EFF"
                printf 'SPOOF_DHCP=%q\n' "$( [[ $DHCP_KIND == off ]] && printf N || printf Y )"
                printf 'SETUP_SSH=%q\n'  "$SETUP_SSH"
                printf 'VPS_HOST=%q\n'   "$VPS_HOST"
                printf 'VPS_USER=%q\n'   "$VPS_USER"
                printf 'VPS_PORT=%q\n'   "$VPS_PORT"
                printf 'RPORT=%q\n'      "$RPORT"
                printf 'LPORT=%q\n'      "$LPORT"
                printf 'SEED=%q\n'       "$SEED"
            } >"$(preset_path "$name")"
            chmod 0600 "$(preset_path "$name")"
            ok "preset saved: $name" ;;
        show)  cat "$(preset_path "$name")" ;;
        list)  ls -1 "$PRESET_DIR" 2>/dev/null | sed 's/\.env$//' ;;
        delete) rm -f "$(preset_path "$name")"; ok "preset deleted: $name" ;;
        *) die_usage "preset needs save|load|show|list|delete" ;;
    esac
}

load_preset() {
    local f; f=$(preset_path "$1")
    [[ -f $f ]] || die "no such preset: $1"
    # shellcheck disable=SC1090
    . "$f"
    PRESET=$1
}

# ---------------------------------------------------------------- history ----
do_history() {
    [[ -d $STATE_ROOT/engagements ]] || { say "no engagements"; return 0; }
    local d
    for d in "$STATE_ROOT"/engagements/*; do
        [[ -d $d ]] || continue
        local id=${d##*/} state=active
        [[ $id == *.reverted ]] && { id=${id%.reverted}; state=reverted; }
        printf '%-40s %-10s %s\n' "$id" "$state" \
            "$(grep -h '^APPLIED_AT=' "$d/manifest.env" 2>/dev/null | cut -d= -f2-)"
    done
}

# ------------------------------------------------------------------ args ----
parse_args() {
    # first pass: preset must load before anything else
    local -a rest=()
    while (($#)); do
        case $1 in
            --preset) PRESET=${2:?}; shift 2 ;;
            *) rest+=("$1"); shift ;;
        esac
    done
    [[ -n $PRESET ]] && load_preset "$PRESET"
    set -- "${rest[@]}"

    while (($#)); do
        case $1 in
            apply|revert|status|check|profiles|history|menu) CMD=$1; shift ;;
            preset) CMD=preset; do_preset "${2-}"; shift 2 || true; exit 0 ;;
            -h|--help) usage; exit 0 ;;
            -p|--profile)  PROFILE=${2:?}; shift 2 ;;
            -i|--iface)    IFACE=${2:?}; shift 2 ;;
            -m|--mac)      MAC=${2:?}; shift 2 ;;
            --oui)         OUI=${2:?}; shift 2 ;;
            -H|--hostname) HOST=${2:?}; shift 2 ;;
            --ttl)         TTL_OVERRIDE=${2:?}; shift 2 ;;
            --ts)          TS_OVERRIDE=${2:?}; shift 2 ;;
            --dhcp)        SPOOF_DHCP=Y; shift ;;
            --no-dhcp)     SPOOF_DHCP=N; shift ;;
            --tunnel)      SETUP_SSH=Y; shift ;;
            --no-tunnel)   SETUP_SSH=N; shift ;;
            --vps)         VPS_HOST=${2:?}; shift 2 ;;
            --vps-user)    VPS_USER=${2:?}; shift 2 ;;
            --vps-port)    VPS_PORT=${2:?}; shift 2 ;;
            --rport)       RPORT=${2:?}; shift 2 ;;
            --lport)       LPORT=${2:?}; shift 2 ;;
            --key)         SSH_KEY=${2:?}; shift 2 ;;
            --seed)        SEED=${2:?}; shift 2 ;;
            --engagement)  ENGAGEMENT=${2:?}; shift 2 ;;
            --no-persist)  PERSIST=0; shift ;;
            --dry-run)     DRY=1; shift ;;
            --force)       FORCE=1; shift ;;
            -y|--yes)      YES=1; shift ;;
            -q|--quiet)    QUIET=1; shift ;;
            -v|--verbose)  VERBOSE=1; shift ;;
            --json)        JSON=1; shift ;;
            *)             die_usage "unknown option: $1" ;;
        esac
    done
}

# ------------------------------------------------------------------ menu ----
menu() {
    while :; do
        cat <<'EOF'

=========================================
  GHOSTBOX
=========================================
  1) Apply profile
  2) Change MAC only
  3) Change hostname only
  4) Status
  5) Revert active engagement
  6) List profiles
  7) History
  0) Quit
=========================================
EOF
        local c
        if ! IFS= read -rp "  Select: " c; then printf '\n'; exit 0; fi
        case $c in
            1) local p
               ask p "  Profile [windows/mac/linux/generic]: " windows
               PROFILE=$p; MAC='' HOST=''; run_apply ;;
            2) IFACE=${IFACE:-$(default_iface)}
               local nm; ask nm "  New MAC or 'random': " random
               [[ ${nm,,} == random ]] && nm=$(random_la_mac)
               valid_mac "$nm" || { warn "bad MAC"; continue; }
               open_engagement; capture_originals
               apply_mac "$nm" || true; renew_lease "$IFACE" ;;
            3) local nh; ask nh "  New hostname: " "host-$RANDOM"
               valid_hostname "$nh" || { warn "bad hostname"; continue; }
               open_engagement; capture_originals
               apply_hostname "$nh" || true ;;
            4) do_status ;;
            5) do_revert ;;
            6) profile_list ;;
            7) do_history ;;
            0) say "Bye."; exit 0 ;;
            *) warn "invalid option" ;;
        esac
    done
}

# ------------------------------------------------------------------ main ----
main() {
    parse_args "$@"
    JSON=${JSON:-0}

    [[ $CMD == status && $JSON == 1 ]] || true
    if [[ $CMD == status ]]; then do_status; exit 0; fi
    if [[ $CMD == profiles ]]; then profile_list; exit 0; fi

    require_root
    need ip; need systemctl

    if need flock; then
        exec 9>"$LOCK_FILE"
        flock -n 9 || die "another ghostbox instance is running"
    fi
    : >>"$LOG_FILE"; chmod 0640 "$LOG_FILE"
    seed_rng

    case $CMD in
        check)   do_check ;;
        revert)  do_revert ;;
        history) do_history ;;
        apply)   run_apply ;;
        menu)    menu ;;
    esac
}

main "$@"