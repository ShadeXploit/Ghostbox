#!/bin/bash
# ghostbox.sh - Drop box fingerprinting setup
# Run as root: sudo bash ghostbox.sh

IFACE="eth0"
MAC_FILE="/etc/ghostbox/mac"
HOST_FILE="/etc/ghostbox/hostname"

mkdir -p /etc/ghostbox

# --- HELPER: Apply MAC ---
apply_mac() {
    local NEW_MAC="$1"
    echo "Setting MAC to $NEW_MAC on $IFACE"
    ip link set $IFACE down
    ip link set $IFACE address $NEW_MAC
    ip link set $IFACE up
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
    if [[ -f /etc/dhcpcd.conf ]] && grep -q "MSFT 5.0" /etc/dhcpcd.conf 2>/dev/null; then
        echo "  DHCP:       Windows spoof active"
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
        cp /etc/dhcpcd.conf /etc/dhcpcd.conf.bak 2>/dev/null
        # Remove previous stealth block if re-running
        sed -i '/# --- Stealth: Windows DHCP fingerprint ---/,$d' /etc/dhcpcd.conf
        cat >> /etc/dhcpcd.conf << 'EOF'

# --- Stealth: Windows DHCP fingerprint ---
vendorclass "MSFT 5.0"
option param_req_list 1,3,6,15,26,28,41,43,44,45,46,47,48,49,51,52,53,54,57,58,59,60,61,66,67,68,70,71,119,121,127,128,129,130,131,132,133,134,135,136,137,138,139,140,141,142,143,144,145,146,147,148,149,150,151,152,153,154,155,156,157,158,159,160,161,162,163,164,165,166,167,168,169,170,171,172,173,174,175,176,177,178,179,180,181,182,183,184,185,186,187,188,189,190,191,192,193,194,195,196,197,198,199,200,201,202,203,204,205,206,207,208,209,210,211,212,213,214,215,216,217,218,219,220,221,222,223,224,225,226,227,228,229,230,231,232,233,234,235,236,237,238,239,240,241,242,243,244,245,246,247,248,249,250,251,252,253,254,255
EOF
        systemctl restart dhcpcd
        sleep 2
        echo "      ✓ DHCP spoofing active (persists via /etc/dhcpcd.conf)"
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
    if [[ -f /etc/dhcpcd.conf.bak ]]; then
        cp /etc/dhcpcd.conf.bak /etc/dhcpcd.conf
        systemctl restart dhcpcd
        echo "  ✓ DHCP reverted"
    fi

    # Services
    systemctl disable --now ghostbox-mac 2>/dev/null
    rm -f /etc/systemd/system/ghostbox-mac.service
    systemctl disable --now stealth-tunnel 2>/dev/null
    rm -f /etc/systemd/system/stealth-tunnel.service
    systemctl daemon-reload
    echo "  ✓ Services removed"

    echo "  Done. Box is back to stock."
}

# --- MAIN MENU ---
# Save originals on first run
if [[ ! -f /etc/ghostbox/original_mac ]]; then
    echo "$(ip link show $IFACE | grep ether | awk '{print $2}')" > /etc/ghostbox/original_mac
fi
if [[ ! -f /etc/ghostbox/original_hostname ]]; then
    echo "$(hostname)" > /etc/ghostbox/original_hostname
fi

while true; do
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
        4) show_status ;;
        5) revert ;;
        0) echo "Bye."; exit 0 ;;
        *) echo "  Invalid option." ;;
    esac
done   
