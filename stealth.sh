#!/usr/bin/env bash
# ghostbox.sh - drop-box fingerprint control for red-team engagements
# Target platform: Kali Linux on Raspberry Pi (ARM64)
#
# ============================================================================
# STUNNEL - read before using --stunnel
# ============================================================================
# --stunnel wraps the SSH transport in TLS so egress sees an opaque TLS
# session to port 443 instead of "SSH-2.0-OpenSSH_9.x Debian" on 22.
#
# This only works if the VPS side is already listening. Required on the VPS:
#
#   1. stunnel in server mode, accept 0.0.0.0:443, connect 127.0.0.1:22
#   2. a certificate (self-signed is fine, the client does not verify)
#   3. sshd on the VPS reachable on loopback
#
# Without that, the tunnel falls back to plain SSH on 443. Still better than
# 22 because it survives most egress filters, but a passive DPI box sees the
# SSH banner. Set --vps-port to match whatever your VPS listens on.
#
# Host key handling: the unit passes -o HostKeyAlias=<vps>, so the key is
# stored under the real name even though the socket goes to 127.0.0.1.
# Pre-seed known_hosts before deploying or accept-new will take whatever
# answers first.
#
# ============================================================================
# WORKFLOW
# ============================================================================
#   1. flash a clean Kali image
#   2. boot it, get network, let it finish first-boot expansion
#   3. recon: pick the OUI and hostname you want to blend into
#   4. ./ghostbox.sh check --profile <p>        # exit 3 means fix something
#   5. ./ghostbox.sh apply --profile <p> ... -y
#   6. ./ghostbox.sh verify                     # or use --paranoid
#   7. sync && systemctl poweroff
#   8. deploy, power on at the target
#
# CLONE ORDER: dd the card BEFORE step 5, never after. A card cloned after
# apply carries the same machine-id, MAC, hostname, DUID and SSH host keys,
# and two boxes on the same segment become trivially linkable.
#
# ============================================================================
# PERSISTENCE - what survives a reboot and what does not
# ============================================================================
# Persists (by design):
#   MAC          udev .link file + fallback oneshot unit with device wait
#   hostname     /etc/hostname, dhcpcd/networkd told not to overwrite it
#   /etc/hosts   127.0.1.1 entry
#   TTL, timestamps   /etc/sysctl.d/90-stealth.conf
#   DHCP fingerprint  backend config, applied before any lease
#   LLDP         lldpd config + enabled service
#   machine-id   /etc/machine-id and the dbus copy
#   SSH host keys     regenerated on disk
#   tunnel       enabled unit
#
# Does NOT persist:
#   DUID         deliberately deleted at apply, so a fresh one is minted on
#                the next boot. Re-running apply --force rotates it again.
#   the lease    the target's DHCP server assigns a new one, which is the
#                point.
#
# After power-on, verify with:
#   journalctl -u ghostbox-bootcheck -b     (if --enable-bootcheck was used)
#   ip -br link show <iface>                (MAC must not be dc:a6:32 etc.)
#   sysctl net.ipv4.ip_default_ttl
#
# ============================================================================
# KNOWN TELLS - what this cannot hide
# ============================================================================
#   p0f / nmap -O      still Linux. TCP option ordering and window scaling
#                      need a userspace stack or a kernel patch.
#   OUI vs baseline    an Apple prefix on a port that was a Pi yesterday is
#                      suspicious in an inventory with history.
#   802.1X / MAB       a spoofed MAC breaks MAB unless it is enrolled.
#   tunnel beacon      a persistent outbound connection. ServerAliveInterval
#                      is 60s; expect a packet a minute.
#   no SMB/NetBIOS     a "Windows" box that never speaks SMB is thin.
#   interface naming   eth0 vs end0 differs across Pi models and kernels.
#                      Keep the card paired with the model it was built on.
#
# Commands:
#   apply      apply a profile or preset (default)
#   verify     diff live state against the manifest (--quick skips the flap)
#   revert     restore the box from the active engagement manifest
#   status     show current state (--json for wrappers)
#   check      preflight the environment, change nothing (exit 3 on failure)
#   profiles   list built-in profiles
#   preset     save|load|show|list|delete reusable presets
#   history    list past engagements
#   menu       interactive menu
#
# Apply options:
#   -p, --profile NAME     windows | mac | linux | generic | custom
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
#       --no-persist       do not install systemd units or the .link file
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

readonly PRL_WINDOWS="1,3,6,15,31,33,43,44,46,47,119,121,249,252"
readonly PRL_MACOS="1,3,6,15,119,95,252,44,46"
readonly PRL_LINUX="1,3,6,12,15,28,42"

CMD=menu
YES=0; QUIET=0; VERBOSE=0; DRY=0; FORCE=0; PERSIST=1; BOOTCHECK=0
JSON=0; PARANOID=0; IDENTITY=1; LLDP=1; STUNNEL=0; QUICK=0
ENGAGEMENT=''; PROFILE=${PROFILE-}; PRESET=${PRESET-}
IFACE=${IFACE-}; MAC=${MAC-}; OUI=${OUI-}; HOST=${HOST-}
MAC_EXPLICIT=0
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

usage() { sed -n '2,120p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

# --------------------------------------------------------------- helpers ----
ask() {
    local var=$1 msg=$2 def=${3-} in=''
    (( QUIET )) || printf '%s' "$msg" >&2
    if IFS= read -r in; then :; else printf '\n' >&2; in=$def; fi
    [[ -z $in ]] && in=$def
    printf -v "$var" '%s' "$in"
}

confirm() { (( YES )) && return 0; local a; ask a "$1 [y/N]: " N; [[ ${a,,} == y* ]]; }
upper()   { printf '%s' "${1^^}"; }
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

# -------------------------------------------------------------- profiles ----
# sysdesc/portdesc exist so LLDP does not out the box as Debian on an Apple OUI.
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
Profiles and what each spoofs:

  windows   MSFT 5.0 vendor class, Windows request list, TTL 128,
            timestamps off, DESKTOP-XXXX, consumer PC OUI, Windows
            LLDP sysdescr, Intel port description.

  mac       Apple OUI, Apple request list (incl. LDAP/WPAD), TTL 64,
            timestamps on, MacBook-Pro.local, Darwin sysdescr, en0.
            Fingerprint only, still Linux at the TCP layer.

  linux     Real laptop OUI, Linux request list, TTL 64,
            timestamps on, ubuntu-xxxx, Ubuntu sysdescr.

  generic   No vendor class, stock DHCP, TTL 64, host-xxxx.

  custom    Flags only, nothing implied.

Backends: networkd (best control, unmanages from NM), dhclient, dhcpcd,
nm (cannot set the request list). Use --backend networkd on Kali Pis.
EOF
}

resolve_profile() {
    local p=${PROFILE:-windows}
    [[ $p == custom ]] || profile_get "$p" ttl >/dev/null || die_usage "unknown profile: $p"
    PROFILE=$p
}

# -------------------------------------------------------------- identity ----
identity_apply() {
    local d=$ENG_PATH
    say "identity: machine-id, DUID, SSH host keys"
    if (( DRY )); then note "would rotate identity material"; return 0; fi

    install -d -m 0700 "$d/identity"
    [[ -f /etc/machine-id ]] && cp -a /etc/machine-id "$d/identity/machine-id.bak"
    [[ -f /var/lib/dbus/machine-id ]] && cp -a /var/lib/dbus/machine-id "$d/identity/dbus-machine-id.bak"
    if compgen -G '/etc/ssh/ssh_host_*' >/dev/null; then
        mkdir -p "$d/identity/ssh"
        cp -a /etc/ssh/ssh_host_* "$d/identity/ssh/"
    fi

    local mid; mid=$(rand_hex 32)
    printf '%s\n' "$mid" >/etc/machine-id
    chmod 0444 /etc/machine-id
    install -d -m 0755 /var/lib/dbus
    printf '%s\n' "$mid" >/var/lib/dbus/machine-id
    chmod 0444 /var/lib/dbus/machine-id

    # DUID stores. Deleting these means the next boot mints a fresh DUID
    # derived from the new machine-id. This is the cross-engagement
    # correlator most teams forget about.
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
    [[ -d $d/identity ]] || return 0
    [[ -f $d/identity/machine-id.bak ]] && cp -a "$d/identity/machine-id.bak" /etc/machine-id
    [[ -f $d/identity/dbus-machine-id.bak ]] && cp -a "$d/identity/dbus-machine-id.bak" /var/lib/dbus/machine-id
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
    if (( DRY )); then note "would write $LLDP_CONF"; return 0; fi
    [[ -f $LLDP_CONF ]] && cp -a "$LLDP_CONF" "$ENG_PATH/lldpd.conf.bak"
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
    systemctl disable --now lldpd.service >/dev/null 2>&1 || true
    if [[ -f $ENG_PATH/lldpd.conf.bak ]]; then cp -a "$ENG_PATH/lldpd.conf.bak" "$LLDP_CONF"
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

# Persist the unmanage so NetworkManager does not re-grab the NIC at boot.
# The runtime `nmcli dev set managed no` alone is lost on reboot.
nm_unmanage_persist() {
    (( DRY )) && return 0
    install -d -m 0755 "$(dirname "$NM_CONF")"
    printf '[keyfile]\nunmanaged-devices=interface-name:%s\n' "$IFACE" >"$NM_CONF"
    chmod 0644 "$NM_CONF"
    nmcli dev set "$IFACE" managed no >/dev/null 2>&1 || warn "could not unmanage $IFACE"
}

nm_remanage() {
    if [[ -f $ENG_PATH/nm_conf.bak ]]; then cp -a "$ENG_PATH/nm_conf.bak" "$NM_CONF"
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
    case $BACKEND_EFF in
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
    if (( DRY )); then note "would set hostname $h"; return 0; fi
    if need hostnamectl; then hostnamectl set-hostname "$h"; else
        printf '%s\n' "$h" >/etc/hostname; hostname "$h"
    fi
    update_hosts "$h"
    # avahi caches the old name, restart so mDNS re-announces correctly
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
    [[ -n $v ]] && eval "printf '%s' $v"
    return 0
}

open_engagement() {
    local id; id=$(current_id)
    if [[ -n $id ]]; then
        (( FORCE )) || die "engagement $id active (--force to layer, or revert first)" 4
        ENG_ID=$id
        dbg "layering onto $ENG_ID"
    else
        ENG_ID=$(new_engagement_id)
        [[ -n $ENGAGEMENT ]] && valid_label "$ENGAGEMENT" && ENG_ID="${ENG_ID}-${ENGAGEMENT}"
        install -d -m 0700 "$(eng_dir "$ENG_ID")"
        printf '%s\n' "$ENG_ID" >"$CURRENT_FILE"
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
    [[ -f $DHCP_CD_CONF ]] && cp -a "$DHCP_CD_CONF" "$ENG_PATH/dhcpcd.conf.bak"
    [[ -f $DHCP_CLIENT_CONF ]] && cp -a "$DHCP_CLIENT_CONF" "$ENG_PATH/dhclient.conf.bak"
    [[ -f $NETD_FILE ]] && cp -a "$NETD_FILE" "$ENG_PATH/network.bak"
    [[ -f $LINK_FILE ]] && cp -a "$LINK_FILE" "$ENG_PATH/link.bak"
    [[ -f $NM_CONF ]] && cp -a "$NM_CONF" "$ENG_PATH/nm_conf.bak"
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
    local mac=$1 cur i ip_bin
    say "MAC $IFACE -> $mac"
    if (( DRY )); then note "would set $mac"; return 0; fi

    if nm_manages; then
        local c; c=$(nm_conn)
        if [[ -n $c ]]; then
            local prop=ethernet.cloned-mac-address
            is_wireless "$IFACE" && prop=wifi.cloned-mac-address
            nmcli con mod "$c" "$prop" "$mac" >/dev/null 2>&1 || warn "nmcli could not set $prop"
            nmcli con up "$c" >/dev/null 2>&1 || true
            sleep 3
        fi
    fi

    cur=$(get_mac "$IFACE")
    [[ ${cur,,} != "${mac,,}" ]] && set_mac_raw "$IFACE" "$mac" || true

    for i in 1 2 3; do
        sleep 1
        cur=$(get_mac "$IFACE")
        [[ ${cur,,} == "${mac,,}" ]] && break
    done

    if [[ ${cur,,} != "${mac,,}" ]]; then
        warn "MAC did not hold (got $cur)"
        is_wireless "$IFACE" && warn "brcmfmac is unreliable at MAC spoofing"
        return 1
    fi
    ok "active and stable: $cur"

    (( PERSIST )) || { note "not persisted"; return 0; }

    # Primary persistence: a udev .link file. udev applies it every time the
    # device appears, which covers the USB-Ethernet enumeration race on Pi
    # hardware that a boot-time oneshot cannot cover.
    install -d -m 0755 /etc/systemd/network
    install -m 0644 /dev/stdin "$LINK_FILE" <<EOF
# ghostbox managed - applied by udev on every device add
[Match]
OriginalName=$IFACE

[Link]
MACAddress=$mac
EOF

    # Fallback oneshot, with a 30s wait for the device to exist.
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
    if (( DRY )); then note "would write $SYSCTL_FILE"; return 0; fi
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
    local kind=$1 vendor='' prl='' nprl=''
    case $kind in
        windows) vendor='MSFT 5.0'; prl=$PRL_WINDOWS ;;
        macos)   prl=$PRL_MACOS ;;
        linux)   prl=$PRL_LINUX ;;
        stock)   prl='' ;;
    esac
    nprl=${prl//,/ }
    say "DHCP fingerprint via $BACKEND_EFF: ${kind}"
    if (( DRY )); then note "would configure $BACKEND_EFF"; return 0; fi

    case $BACKEND_EFF in
        networkd)
            nm_unmanage_persist
            install -d -m 0755 /etc/systemd/network
            {
                printf '# ghostbox managed\n[Match]\nName=%s\n\n[Network]\nDHCP=ipv4\n' "$IFACE"
                printf '\n[DHCPv4]\nClientIdentifier=mac\nSendHostname=yes\n'
                [[ -n $HOST ]] && printf 'Hostname=%s\n' "${HOST%%.local}"
                [[ -n $nprl ]] && printf 'RequestOptions=%s\n' "$nprl"
                [[ -n $vendor ]] && printf 'VendorClassIdentifier=%s\n' "$vendor"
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
                [[ -n $vendor ]] && printf 'send vendor-class-identifier "%s";\n' "$vendor"
                [[ -n $prl ]]    && printf 'send dhcp-parameter-request-list %s;\n' "$prl"
                [[ -n $HOST ]]   && printf 'send host-name "%s";\n' "${HOST%%.local}"
                printf '# <<< ghostbox <<<\n'
            } >>"$DHCP_CLIENT_CONF"
            ;;
        dhcpcd)
            strip_block "$DHCP_CD_CONF" '# >>> ghostbox >>>' '# <<< ghostbox <<<'
            {
                printf '\n# >>> ghostbox >>>\n'
                printf 'nohook hostname\n'
                [[ -n $vendor ]] && printf 'vendorclassid "%s"\n' "$vendor"
                [[ -n $prl ]]    && printf 'option param_req_list %s\n' "$prl"
                [[ -n $HOST ]]   && printf 'hostname "%s"\n' "${HOST%%.local}"
                printf '# <<< ghostbox <<<\n'
            } >>"$DHCP_CD_CONF"
            systemctl restart dhcpcd >/dev/null 2>&1 || warn "dhcpcd restart failed"
            ;;
        nm)
            local c; c=$(nm_conn)
            [[ -n $c ]] || { warn "no NetworkManager connection for $IFACE"; return 0; }
            nmcli con mod "$c" ipv4.dhcp-client-id mac >/dev/null 2>&1 || true
            nmcli con mod "$c" ipv4.dhcp-send-hostname yes >/dev/null 2>&1 || true
            [[ -n $HOST ]] && nmcli con mod "$c" ipv4.dhcp-hostname "${HOST%%.local}" >/dev/null 2>&1 || true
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
    local autossh_bin key connect_port=22
    autossh_bin=$(command -v autossh) || die "autossh missing (apt-get install -y autossh)"
    key=${SSH_KEY:-/root/.ssh/id_ed25519}
    [[ -r $key ]] || die "SSH key unreadable: $key"
    (( STUNNEL )) && connect_port=2222

    say "Tunnel $VPS_HOST:$RPORT -> 127.0.0.1:$LPORT (port $VPS_PORT${STUNNEL:+, TLS})"
    if (( DRY )); then note "would install tunnel units"; return 0; fi

    if (( STUNNEL )); then
        need stunnel || need stunnel4 || die "stunnel missing (apt-get install -y stunnel4)"
        install -d -m 0755 /etc/stunnel
        cat >"$STUNNEL_CONF" <<EOF
# ghostbox managed
# Client side of the TLS wrapper. The VPS must run stunnel in server mode
# accepting TLS on ${VPS_PORT} and forwarding to 127.0.0.1:22, otherwise
# the tunnel never comes up. See the STUNNEL block in the script header.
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

    # HostKeyAlias keeps the stored host key under the real name even though
    # the socket goes to loopback through stunnel.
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

    local i
    for i in $(seq 1 15); do
        systemctl is-active --quiet stealth-tunnel.service && { ok "tunnel running"; return 0; }
        sleep 1
    done
    warn "tunnel not active after 15s"
    return 1
}

apply_bootcheck() {
    (( BOOTCHECK )) || return 0
    say "boot check"
    if (( DRY )); then note "would install $BOOT_UNIT"; return 0; fi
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

do_verify() {
    local id; id=$(current_id)
    [[ -n $id ]] || die "no active engagement"
    local want_mac want_host want_ttl want_ts want_prl want_vendor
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
    [[ ${cur,,} == "${want_mac,,}" ]]; vchk "mac matches manifest" $? "$cur"
    mac_is_unicast "$cur"; vchk "mac is unicast" $?

    local oui; oui=$(manifest_get "$id" OUI)
    [[ -n $oui ]] && { [[ ${cur,,} == "${oui,,}:"* ]]; vchk "mac prefix is $oui" $?; }

    local t; t=$(sysctl -n net.ipv4.ip_default_ttl)
    [[ $t == "$want_ttl" ]]; vchk "ttl is $want_ttl" $? "$t"
    t=$(sysctl -n net.ipv4.tcp_timestamps)
    [[ $t == "$want_ts" ]]; vchk "timestamps is $want_ts" $? "$t"
    [[ $(hostname) == "$want_host" ]]; vchk "hostname is $want_host" $? "$(hostname)"

    local mid; mid=$(cat /etc/machine-id)
    if [[ -f "$ENG_PATH/identity/machine-id.bak" ]]; then
        [[ $mid != "$(cat "$ENG_PATH/identity/machine-id.bak")" ]]
        vchk "machine-id rotated" $? "$mid"
    fi

    # persistence wiring present?
    if [[ $(manifest_get "$id" PERSIST) == 1 ]]; then
        [[ -f $LINK_FILE ]] && grep -q "MACAddress=$want_mac" "$LINK_FILE"
        vchk "udev .link installed" $?
        systemctl is-enabled --quiet ghostbox-mac.service 2>/dev/null
        vchk "fallback unit enabled" $?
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
    [[ ${cur,,} == "${want_mac,,}" ]]; vchk "mac survives reconnect" $? "$cur"

    if [[ -n $want_prl ]]; then
        say ""
        say "capturing one DHCP exchange (25s)"
        local cap; cap=$(mktemp --suffix=.pcap)
        timeout 25 tcpdump -i "$IFACE" -w "$cap" -c 4 'port 67 or port 68' >/dev/null 2>&1 || true
        if [[ -s $cap ]]; then
            if need tshark; then
                local got
                got=$(tshark -r "$cap" -Y 'dhcp.option.dhcp == 3' -T fields \
                        -e dhcp.option.parameter_request_list_item 2>/dev/null | head -1 | tr ',' ' ')
                [[ -n $got ]] && { [[ $got == "${want_prl//,/ }" ]]; vchk "option 55 matches profile" $? "$got"; }
                if [[ -n $want_vendor ]]; then
                    got=$(tshark -r "$cap" -Y 'dhcp.option.dhcp == 3' -T fields \
                            -e dhcp.option.vendor_class_id 2>/dev/null | head -1)
                    [[ $got == "$want_vendor" ]]; vchk "option 60 is $want_vendor" $? "$got"
                fi
            else
                warn "tshark absent, weak option 60 check only"
                if [[ -n $want_vendor ]]; then
                    tcpdump -r "$cap" -A 2>/dev/null | grep -qa "$want_vendor"
                    vchk "option 60 present" $?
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
    [[ -n $iface ]] && printf '  MAC:         %s\n' "$(get_mac "$iface" 2>/dev/null || printf n/a)"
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
    local fail=0 iface=${IFACE:-$(default_iface)}
    say "preflight"
    [[ ${EUID:-$(id -u)} -eq 0 ]] || { warn "not root"; fail=1; }
    for t in ip sysctl systemctl flock hostname od; do need "$t" || { warn "missing: $t"; fail=1; }; done
    need tcpdump || warn "tcpdump absent (verify needs it)"
    need tshark || warn "tshark absent (verify falls back to weak checks)"
    [[ -w /etc/hosts ]] || { warn "/etc/hosts not writable"; fail=1; }
    [[ -d /run/systemd/system ]] || { warn "systemd not running"; fail=1; }

    if [[ -n $iface ]] && valid_iface "$iface"; then
        say "interface: $iface"
        is_wireless "$iface" && warn "$iface is wireless; brcmfmac may not hold a spoofed MAC"
        local drv; drv=$(basename "$(readlink -f "/sys/class/net/$iface/device/driver" 2>/dev/null)" 2>/dev/null || true)
        [[ -n $drv ]] && say "driver: $drv"
    else
        warn "no usable interface (${iface:-none})"; fail=1
    fi

    local b; b=${BACKEND:-auto}
    [[ $b == auto ]] && b=$(detect_backend)
    say "dhcp backend: $b"
    case $b in
        none)     warn "no DHCP backend, fingerprints will not work"; fail=1 ;;
        nm)       warn "nm cannot set the request list; prefer --backend networkd" ;;
        networkd) need systemctl || { warn "networkd needs systemd"; fail=1; } ;;
    esac
    case ${PROFILE:-windows} in
        windows|mac|linux) [[ $b == networkd || $b == dhclient || $b == dhcpcd ]] || fail=1 ;;
    esac

    (( LLDP )) && { need lldpd || warn "lldpd absent, LLDP will be skipped"; }
    if [[ ${SETUP_SSH:-N} == Y ]]; then
        need autossh || { warn "autossh missing"; fail=1; }
        [[ -r ${SSH_KEY:-/root/.ssh/id_ed25519} ]] || { warn "SSH key unreadable"; fail=1; }
        (( STUNNEL )) && { need stunnel || need stunnel4 || { warn "stunnel missing"; fail=1; }; }
    fi
    (( BOOTCHECK )) && [[ -w /usr/local/sbin ]] || { (( BOOTCHECK )) && { warn "/usr/local/sbin not writable"; fail=1; }; }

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
    [[ $DHCP_KIND == off ]] || [[ $BACKEND_EFF != none ]] || warn "no DHCP backend, fingerprint will no-op"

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
        (( STUNNEL )) && warn "stunnel needs the VPS side listening on $VPS_PORT, see header"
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
    [[ $SETUP_SSH == Y ]] && note "  ->         $VPS_USER@$VPS_HOST:$VPS_PORT -R $RPORT:$LPORT"
    note "seed:       $SEED"
    say ""
    note "all of this survives reboot. sync before powering down."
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
    (( IDENTITY ))          && (( total++ ))
    [[ $SPOOF_DHCP != off ]] && (( total++ ))
    (( LLDP ))              && (( total++ ))
    [[ $SETUP_SSH == Y ]]   && (( total++ ))

    if (( IDENTITY )); then say "[$step/$total] identity"; identity_apply; (( step++ )); fi
    say "[$step/$total] MAC";      apply_mac "$MAC" || warn "MAC incomplete"; (( step++ ))
    say "[$step/$total] hostname"; apply_hostname "$HOST" || warn "hostname incomplete"; (( step++ ))
    say "[$step/$total] sysctl";   apply_sysctl; (( step++ ))
    if [[ $SPOOF_DHCP != off ]]; then say "[$step/$total] DHCP"; apply_dhcp "$DHCP_KIND"; (( step++ )); fi
    if (( LLDP )); then say "[$step/$total] LLDP"; lldp_apply; (( step++ )); fi
    if [[ $SETUP_SSH == Y ]]; then say "[$step/$total] tunnel"; apply_tunnel || true; (( step++ )); fi
    apply_bootcheck

    renew_lease "$IFACE"
    (( DRY )) || sync
    say ""
    do_status
    (( PARANOID )) && { say ""; do_verify; }
    say "ready to deploy. sync done, power off when you are."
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

    systemctl disable --now ghostbox-mac.service 2>/dev/null || true
    systemctl disable --now ghostbox-bootcheck.service 2>/dev/null || true
    systemctl disable --now stealth-tunnel.service 2>/dev/null || true
    systemctl disable --now ghostbox-stunnel.service 2>/dev/null || true
    rm -f "$MAC_UNIT" "$BOOT_UNIT" "$TUNNEL_UNIT" "$STUNNEL_UNIT" "$STUNNEL_CONF"
    rm -f "$LINK_FILE" "$INSTALLED_SELF" "$BOOT_LOG"
    systemctl daemon-reload 2>/dev/null || true
    ok "services and .link removed"

    local be; be=$(manifest_get "$id" BACKEND)
    strip_block "$DHCP_CD_CONF" '# >>> ghostbox >>>' '# <<< ghostbox <<<'
    strip_block "$DHCP_CLIENT_CONF" '# >>> ghostbox >>>' '# <<< ghostbox <<<'
    if [[ -f $d/network.bak ]]; then cp -a "$d/network.bak" "$NETD_FILE"; else rm -f "$NETD_FILE"; fi
    if [[ -f $d/link.bak ]]; then cp -a "$d/link.bak" "$LINK_FILE"; fi
    if [[ -f $d/dhcpcd.conf.bak ]]; then cp -a "$d/dhcpcd.conf.bak" "$DHCP_CD_CONF"; fi
    if [[ -f $d/dhclient.conf.bak ]]; then cp -a "$d/dhclient.conf.bak" "$DHCP_CLIENT_CONF"; fi
    if [[ $be == networkd ]] && need nmcli; then
        nm_remanage
        systemctl disable --now systemd-networkd >/dev/null 2>&1 || true
    fi
    ok "DHCP config restored"

    [[ $(manifest_get "$id" LLDP) == 1 ]] && lldp_revert

    if [[ -f $d/original_mac && -n $iface ]] && valid_iface "$iface"; then
        set_mac_raw "$iface" "$(cat "$d/original_mac")" && ok "MAC restored" || warn "MAC restore failed"
    fi
    if [[ -f $d/original_hostname ]]; then
        set_hostname "$(cat "$d/original_hostname")" && ok "hostname restored" || warn "hostname restore failed"
    fi
    [[ -f $d/hosts.bak ]] && { cat "$d/hosts.bak" >/etc/hosts; ok "/etc/hosts restored"; }

    rm -f "$SYSCTL_FILE"; sysctl --system >/dev/null 2>&1 || true
    ok "sysctl defaults restored"

    [[ $(manifest_get "$id" IDENTITY) == 1 ]] && identity_revert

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
    install -d -m 0700 "$PRESET_DIR"
    case $action in
        save)
            valid_label "$name" || die_usage "invalid preset name"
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
            } >"$(preset_path "$name")"
            chmod 0600 "$(preset_path "$name")"
            ok "preset saved: $name" ;;
        show)   cat "$(preset_path "$name")" ;;
        list)   ls -1 "$PRESET_DIR" 2>/dev/null | sed 's/\.env$//' ;;
        delete) rm -f "$(preset_path "$name")"; ok "deleted: $name" ;;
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
    local d
    for d in "$STATE_ROOT"/engagements/*; do
        [[ -d $d ]] || continue
        local id=${d##*/} state=active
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
  5) Verify
  6) Revert active engagement
  7) List profiles
  8) History
  0) Quit
=========================================
EOF
        local c
        if ! IFS= read -rp "  Select: " c; then printf '\n'; exit 0; fi
        case $c in
            1) local p; ask p "  Profile [windows/mac/linux/generic]: " windows
               PROFILE=$p; MAC=''; HOST=''; run_apply ;;
            2) IFACE=${IFACE:-$(default_iface)}
               local nm; ask nm "  New MAC or 'random': " random
               [[ ${nm,,} == random ]] && nm=$(random_la_mac)
               valid_mac "$nm" || { warn "bad MAC"; continue; }
               open_engagement; capture_originals; apply_mac "$nm" || true; renew_lease "$IFACE" ;;
            3) local nh; ask nh "  New hostname: " "host-$RANDOM"
               valid_hostname "$nh" || { warn "bad hostname"; continue; }
               open_engagement; capture_originals; apply_hostname "$nh" || true ;;
            4) do_status ;;
            5) do_verify ;;
            6) do_revert ;;
            7) profile_list ;;
            8) do_history ;;
            0) say "Bye."; exit 0 ;;
            *) warn "invalid option" ;;
        esac
    done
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