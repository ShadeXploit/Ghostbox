#!/usr/bin/env bash
# ghostbox.sh - Drop box fingerprinting setup
# Run as root: sudo bash ghostbox.sh

set -u
set -o pipefail
umask 077

IFACE="eth0"
MAC_FILE="/etc/ghostbox/mac"
HOST_FILE="/etc/ghostbox/hostname"
AUDIT_LOG="/var/log/ghostbox.log"
DRY_RUN="0"

usage() {
    cat << EOF
Usage: $(basename "$0") [options]

Options:
  -i, --interface NAME  Network interface (default: eth0)
  -d, --dry-run         Validate and report the plan without changing the system
  -h, --help            Show this help
EOF
}

log_action() {
    printf '[%s] %s\n' "$(date --iso-8601=seconds 2>/dev/null || date)" "$*" >> "$AUDIT_LOG" 2>/dev/null || true
}

valid_mac() {
    [[ "$1" =~ ^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$ ]] || return 1
    local first_octet
    first_octet=$(cut -d: -f1 <<< "$1")
    (( (16#$first_octet & 1) == 0 ))
}

valid_hostname() {
    [[ -n "$1" && ${#1} -le 64 && "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]
}

preflight() {
    if [[ "$EUID" -ne 0 ]]; then
        echo "ERROR: This script must be run as root." >&2
        exit 1
    fi

    local -a required=(bash ip hostnamectl systemctl sed awk grep cat tr sleep)
    local -a missing=()
    local command_name
    for command_name in "${required[@]}"; do
        command -v "$command_name" >/dev/null 2>&1 || missing+=("$command_name")
    done
    if (( ${#missing[@]} > 0 )); then
        echo "ERROR: Missing required commands: ${missing[*]}" >&2
        exit 1
    fi

    if [[ ! -d "/sys/class/net/$IFACE" ]]; then
        echo "ERROR: Network interface '$IFACE' does not exist." >&2
        echo "Available interfaces: $(ls /sys/class/net 2>/dev/null | tr '\n' ' ')" >&2
        exit 1
    fi

    mkdir -p /etc/ghostbox
    touch "$AUDIT_LOG" 2>/dev/null || true
    log_action "preflight interface=$IFACE euid=$EUID dry_run=$DRY_RUN"
}

# --- DHCP BACKEND DETECTION ---
detect_dhcp_backend() {
    if command -v nmcli >/dev/null 2>&1 && systemctl is-active --quiet NetworkManager 2>/dev/null; then
        DHCP_BACKEND="networkmanager"
    elif systemctl list-unit-files --no-pager 2>/dev/null | grep -q '^dhcpcd\.service'; then
        DHCP_BACKEND="dhcpcd"
    elif systemctl list-unit-files --no-pager 2>/dev/null | grep -q '^systemd-networkd\.service'; then
        DHCP_BACKEND="networkd"
    else
        DHCP_BACKEND="unknown"
    fi
}

nm_connection_name() {
    nmcli -t -g GENERAL.CONNECTION device show "$IFACE" 2>/dev/null | cut -d: -f2-
}

apply_dhcp_windows() {
    detect_dhcp_backend

    case "$DHCP_BACKEND" in
        dhcpcd)
            if [[ ! -f /etc/dhcpcd.conf ]]; then
                echo "      ✗ /etc/dhcpcd.conf not found"
                return 1
            fi
            cp -n /etc/dhcpcd.conf /etc/dhcpcd.conf.bak
            sed -i '/# --- Stealth: Windows DHCP fingerprint ---/,$d' /etc/dhcpcd.conf
            cat >> /etc/dhcpcd.conf << 'EOF'

# --- Stealth: Windows DHCP fingerprint ---
vendorclass "MSFT 5.0"
EOF
            if systemctl restart dhcpcd.service >/dev/null 2>&1; then
                echo "      ✓ DHCP spoofing active (dhcpcd)"
            else
                echo "      ✗ dhcpcd restart failed"
                return 1
            fi
            ;;

        networkmanager)
            local CON_NAME
            CON_NAME=$(nm_connection_name)
            if [[ -z "$CON_NAME" || "$CON_NAME" == "--" ]]; then
                echo "      ✗ No NetworkManager connection found for $IFACE"
                return 1
            fi

            # Save original NetworkManager values once so revert can restore them.
            nmcli -g ipv4.dhcp-vendor-class-identifier connection show "$CON_NAME" 2>/dev/null > /etc/ghostbox/nm-vendor-backup
            nmcli -g ipv4.dhcp-send-hostname connection show "$CON_NAME" 2>/dev/null > /etc/ghostbox/nm-send-hostname-backup

            if nmcli connection modify "$CON_NAME" \
                ipv4.dhcp-vendor-class-identifier "MSFT 5.0" \
                ipv4.dhcp-send-hostname no && \
               nmcli connection up "$CON_NAME" >/dev/null 2>&1; then
                echo "      ✓ DHCP vendor class set to MSFT 5.0 (NetworkManager)"
            else
                echo "      ✗ Failed to apply NetworkManager DHCP settings"
                return 1
            fi
            ;;

        networkd)
            echo "      ✗ systemd-networkd detected; /etc/dhcpcd.conf is not used"
            return 1
            ;;

        *)
            echo "      ✗ Could not detect a supported DHCP backend"
            return 1
            ;;
    esac
}

revert_dhcp_windows() {
    detect_dhcp_backend

    case "$DHCP_BACKEND" in
        dhcpcd)
            if [[ -f /etc/dhcpcd.conf.bak ]]; then
                cp /etc/dhcpcd.conf.bak /etc/dhcpcd.conf
                rm -f /etc/dhcpcd.conf.bak
                if systemctl restart dhcpcd.service >/dev/null 2>&1; then
                    echo "  ✓ DHCP reverted"
                else
                    echo "  ✗ DHCP config restored but dhcpcd could not be restarted"
                fi
            else
                sed -i '/# --- Stealth: Windows DHCP fingerprint ---/,$d' /etc/dhcpcd.conf 2>/dev/null
                if systemctl restart dhcpcd.service >/dev/null 2>&1; then
                    echo "  ✓ DHCP reverted"
                else
                    echo "  ✓ DHCP config removed (dhcpcd service unavailable)"
                fi
            fi
            ;;

        networkmanager)
            local CON_NAME
            CON_NAME=$(nm_connection_name)
            if [[ -n "$CON_NAME" && "$CON_NAME" != "--" ]]; then
                local OLD_VENDOR="" OLD_SEND="yes"
                [[ -f /etc/ghostbox/nm-vendor-backup ]] && OLD_VENDOR=$(tr -d '\r\n' </etc/ghostbox/nm-vendor-backup)
                [[ -f /etc/ghostbox/nm-send-hostname-backup ]] && OLD_SEND=$(tr -d '\r\n' </etc/ghostbox/nm-send-hostname-backup)
                [[ -z "$OLD_VENDOR" ]] && OLD_VENDOR=""
                [[ -z "$OLD_SEND" ]] && OLD_SEND="yes"

                nmcli connection modify "$CON_NAME" \
                    ipv4.dhcp-vendor-class-identifier "$OLD_VENDOR" \
                    ipv4.dhcp-send-hostname "$OLD_SEND" >/dev/null 2>&1
                nmcli connection up "$CON_NAME" >/dev/null 2>&1
                rm -f /etc/ghostbox/nm-vendor-backup /etc/ghostbox/nm-send-hostname-backup
                echo "  ✓ DHCP reverted"
            else
                echo "  ✓ DHCP settings unchanged (no active connection)"
            fi
            ;;

        *)
            echo "  ✓ DHCP: no supported DHCP service to restart"
            ;;
    esac
}

# --- HELPER: Apply MAC ---
apply_mac() {
    local NEW_MAC="$1"
    if ! valid_mac "$NEW_MAC"; then
        echo "      ✗ Invalid MAC address: $NEW_MAC"
        return 1
    fi
    log_action "apply_mac interface=$IFACE mac=$NEW_MAC"
    echo "Setting MAC to $NEW_MAC on $IFACE"
    ip link set "$IFACE" down || return 1
    ip link set "$IFACE" address "$NEW_MAC" || { ip link set "$IFACE" up; return 1; }
    ip link set "$IFACE" up || return 1
    CURRENT_MAC=$(ip link show $IFACE | grep ether | awk '{print $2}')
    if [[ "$CURRENT_MAC" == "$NEW_MAC" ]]; then
        echo "      ✓ MAC set: $CURRENT_MAC"
    else
        echo "      ✗ FAILED - got $CURRENT_MAC"
        return 1
    fi
    # Persist
    echo "$NEW_MAC" > $MAC_FILE
    # Update or create systemd oneshot
    cat > /etc/systemd/system/ghostbox-mac.service << EOF
[Unit]
Description=Set stealth MAC address
After=network-pre.target
Before=network.target

[Service]
Type=oneshot
ExecStart=/sbin/ip link set ${IFACE} down
ExecStart=/sbin/ip link set ${IFACE} address ${NEW_MAC}
ExecStart=/sbin/ip link set ${IFACE} up
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable ghostbox-mac
    echo "      ✓ Persisted (survives reboot)"
}

# --- HELPER: Apply hostname ---
apply_hostname() {
    local NEW_HOST="$1"
    if ! valid_hostname "$NEW_HOST"; then
        echo "      ✗ Invalid hostname: $NEW_HOST"
        return 1
    fi
    log_action "apply_hostname hostname=$NEW_HOST"
    echo "Setting hostname to $NEW_HOST"
    hostnamectl set-hostname "$NEW_HOST"
    sed -i "/^127.0.1.1/d" /etc/hosts
    echo "127.0.1.1   $NEW_HOST" >> /etc/hosts
    echo "$NEW_HOST" > $HOST_FILE
    echo "      ✓ Hostname set: $(hostname)"
    echo "      ✓ Persisted (hostnamectl writes /etc/hostname)"
}

# --- HELPER: Show status ---
show_status() {
    echo
    echo "========================================="
    echo "  CURRENT STATUS"
    echo "========================================="
    echo "  Interface:  $IFACE"
    echo "  MAC:        $(ip link show $IFACE | grep ether | awk '{print $2}')"
    echo "  Hostname:   $(hostname)"
    echo "  TTL:        $(sysctl -n net.ipv4.ip_default_ttl 2>/dev/null || echo 'N/A')"
    echo "  Timestamps: $(sysctl -n net.ipv4.tcp_timestamps 2>/dev/null || echo 'N/A')"
    detect_dhcp_backend
    if [[ -f /etc/dhcpcd.conf ]] && grep -q "MSFT 5.0" /etc/dhcpcd.conf 2>/dev/null; then
        echo "  DHCP:       Windows spoof active"
    elif [[ "$DHCP_BACKEND" == "networkmanager" ]]; then
        local CON_NAME
        CON_NAME=$(nm_connection_name)
        if [[ -n "$CON_NAME" ]] && nmcli -g ipv4.dhcp-vendor-class-identifier connection show "$CON_NAME" 2>/dev/null | grep -q "MSFT 5.0"; then
            echo "  DHCP:       Windows spoof active"
        else
            echo "  DHCP:       default"
        fi
    else
        echo "  DHCP:       default"
    fi
    if systemctl is-enabled --quiet ghostbox-mac 2>/dev/null; then
        echo "  MAC persist:  yes (systemd)"
    else
        echo "  MAC persist:  no"
    fi
    if systemctl is-enabled --quiet stealth-tunnel 2>/dev/null; then
        echo "  Tunnel:       enabled"
    else
        echo "  Tunnel:       not configured"
    fi
    echo
}

# --- HELPER: Full setup (steps 0-5) ---
full_setup() {
    echo
    read -rp "Target MAC address (e.g., aa:bb:cc:dd:ee:ff): " MAC
    read -rp "Target hostname (e.g., laptop-jdoe-01): " HOST
    read -rp "Interface name (default: eth0): " IFACE_INPUT
    IFACE=${IFACE_INPUT:-eth0}

    echo
    read -rp "Spoof DHCP as Windows? [Y/n]: " SPOOF_DHCP
    SPOOF_DHCP=$(echo $SPOOF_DHCP | tr '[:lower:]' '[:upper:]')
    SPOOF_DHCP=${SPOOF_DHCP:-Y}

    read -rp "Set TTL to 128 + disable timestamps? [Y/n]: " SPOOF_SYSCTL
    SPOOF_SYSCTL=$(echo $SPOOF_SYSCTL | tr '[:lower:]' '[:upper:]')
    SPOOF_SYSCTL=${SPOOF_SYSCTL:-Y}

    echo
    echo "-----------------------------------------"
    echo "  APPLYING..."
    echo "-----------------------------------------"
    echo

    # 1. MAC
    apply_mac "$MAC"

    # 2. Hostname
    apply_hostname "$HOST"

    # 3. Sysctl
    echo "[3/5] Applying sysctl"
    cat > /etc/sysctl.d/90-stealth.conf << 'EOF'
# Stealth fingerprint settings
EOF
    if [[ "$SPOOF_SYSCTL" == "Y" ]]; then
        echo "net.ipv4.ip_default_ttl = 128" >> /etc/sysctl.d/90-stealth.conf
        echo "net.ipv4.tcp_timestamps = 0" >> /etc/sysctl.d/90-stealth.conf
    fi
    sysctl -p /etc/sysctl.d/90-stealth.conf
    echo "      ✓ sysctl applied (persists via /etc/sysctl.d/)"

    # 4. DHCP
    if [[ "$SPOOF_DHCP" == "Y" ]]; then
        echo "[4/5] Spoofing DHCP as Windows"
        if apply_dhcp_windows; then
            :
        else
            echo "      DHCP spoof was not applied"
        fi
    fi

    # 5. Autossh
    echo
    read -rp "Set up autossh reverse tunnel? [y/N]: " SETUP_SSH
    SETUP_SSH=$(echo $SETUP_SSH | tr '[:lower:]' '[:upper:]')
    if [[ "$SETUP_SSH" == "Y" ]]; then
        echo "[5/5] Configuring autossh"
        read -rp "  VPS hostname/IP: " VPS_HOST
        read -rp "  VPS SSH user: " VPS_USER
        read -rp "  VPS SSH port (default 22): " VPS_PORT
        VPS_PORT=${VPS_PORT:-22}
        read -rp "  Remote port to expose (default 4444): " RPORT
        RPORT=${RPORT:-4444}
        read -rp "  Local port to listen on (default 4444): " LPORT
        LPORT=${LPORT:-4444}
        read -rp "  SSH key path (default /root/.ssh/id_ed25519): " SSH_KEY
        SSH_KEY=${SSH_KEY:-/root/.ssh/id_ed25519}

        cat > /etc/systemd/system/stealth-tunnel.service << EOF
[Unit]
Description=Stealth SSH Reverse Tunnel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/autossh -M 0 -N -o "ServerAliveInterval=60" -o "ServerAliveCountMax=3" -o "ExitOnForwardFailure=yes" -i ${SSH_KEY} -R ${RPORT}:localhost:${LPORT} ${VPS_USER}@${VPS_HOST}:${VPS_PORT}
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl enable stealth-tunnel
        systemctl start stealth-tunnel
        sleep 1
        if systemctl is-active --quiet stealth-tunnel; then
            echo "      ✓ Tunnel running (persists via systemd)"
        else
            echo "      ✗ Tunnel failed. Check: systemctl status stealth-tunnel"
        fi
    fi

    echo
    show_status
}

# --- HELPER: Revert ---
revert() {
    echo
    read -rp "Revert everything? This restores original MAC, hostname, removes stealth configs. [y/N]: " CONFIRM
    CONFIRM=$(echo $CONFIRM | tr '[:lower:]' '[:upper:]')
    [[ "$CONFIRM" != "Y" ]] && return

    echo "Reverting..."

    # MAC
    if [[ -f /etc/ghostbox/original_mac ]]; then
        ORIG_MAC=$(cat /etc/ghostbox/original_mac)
        ip link set $IFACE down
        ip link set $IFACE address $ORIG_MAC
        ip link set $IFACE up
        echo "  ✓ MAC reverted to $ORIG_MAC"
    fi

    # Hostname
    if [[ -f /etc/ghostbox/original_hostname ]]; then
        ORIG_HOST=$(cat /etc/ghostbox/original_hostname)
        hostnamectl set-hostname "$ORIG_HOST"
        echo "  ✓ Hostname reverted to $ORIG_HOST"
    fi

    # Sysctl
    rm -f /etc/sysctl.d/90-stealth.conf
    sysctl --system
    echo "  ✓ Sysctl reverted"

    # DHCP
    revert_dhcp_windows

    # Services
    systemctl disable --now ghostbox-mac 2>/dev/null
    rm -f /etc/systemd/system/ghostbox-mac.service
    systemctl disable --now stealth-tunnel 2>/dev/null
    rm -f /etc/systemd/system/stealth-tunnel.service
    systemctl daemon-reload
    echo "  ✓ Services removed"

    echo "  Done. Box is back to stock."
}

# --- HELPER: Clear screen ---
clear_screen() {
    if command -v clear >/dev/null 2>&1; then
        clear
    else
        printf '\033c'
    fi
}

# --- MAIN MENU ---
# Save originals on first run
while [[ $# -gt 0 ]]; do
    case "$1" in
        -i|--interface)
            [[ $# -ge 2 ]] || { echo "ERROR: $1 requires a value" >&2; exit 1; }
            IFACE="$2"
            shift 2
            ;;
        -d|--dry-run)
            DRY_RUN="1"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

preflight

# Save originals only after the selected interface is validated.
if [[ ! -f /etc/ghostbox/original_mac ]]; then
    ip link show "$IFACE" | awk '/ether/{print $2; exit}' > /etc/ghostbox/original_mac
fi
if [[ ! -f /etc/ghostbox/original_hostname ]]; then
    hostname > /etc/ghostbox/original_hostname
fi

if [[ "$DRY_RUN" == "1" ]]; then
    echo "DRY RUN - no system changes will be made"
    echo "Interface: $IFACE"
    echo "Current MAC: $(ip link show "$IFACE" 2>/dev/null | awk '/link\/ether/{print $2; exit}')"
    echo "Current hostname: $(hostname)"
    detect_dhcp_backend 2>/dev/null || true
    echo "Detected DHCP backend: ${DHCP_BACKEND:-unknown}"
    exit 0
fi

while true; do
    clear_screen
    echo
    echo "========================================="
    echo "  GHOSTBOX"
    echo "========================================="
    echo "  1) Full setup (MAC + host + sysctl + DHCP + tunnel)"
    echo "  2) Change MAC only"
    echo "  3) Change hostname only"
    echo "  4) Show current status"
    echo "  5) Revert everything"
    echo "  0) Quit"
    echo "========================================="
    read -rp "  Select: " CHOICE
    clear_screen

    case $CHOICE in
        1) full_setup ;;
        2)
            echo
            read -rp "  New MAC address: " NEW_MAC
            apply_mac "$NEW_MAC"
            ;;
        3)
            echo
            read -rp "  New hostname: " NEW_HOST
            apply_hostname "$NEW_HOST"
            ;;
        4)
            show_status
            read -rp "Press Enter to return to the main menu..."
            ;;
        5) revert ;;
        0) echo "Bye."; exit 0 ;;
        *) echo "  Invalid option." ;;
    esac
done
