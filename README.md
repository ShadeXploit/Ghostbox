## Name Options

| Name | Why |
|---|---|
| **ghostbox** | Clean, descriptive, easy to find on GitHub |
| **mimic** | Short, one word, says exactly what it does |
| **chameleon** | Classic, obvious metaphor |
| **shadowbox** | Slightly more "red team" sounding |

I'd go with **ghostbox** — short, memorable, not already taken by a major project.

## README

```markdown
# ghostbox

Interactive drop box fingerprinting setup for Kali Linux.

One script. One prompt. Blends in.

## What it does

| Step | Action | Defeats |
|------|--------|---------|
| 1 | Clones a target MAC address | arpwatch, new-MAC alerts, switch MAC flapping |
| 2 | Sets hostname to match target | mDNS, LLMNR, SMB name resolution, NAC |
| 3 | Applies sysctl (TTL=128, no timestamps) | p0f, Nmap -O, JA4T |
| 4 | Spoofs DHCP vendor + PRL as Windows | FingerBank, PacketFence, Infoblox, NDR |
| 5 | Optional: autossh reverse tunnel to VPS | C2 without WireGuard/Tailscale signature |

## Requirements

- Kali Linux (or any Debian-based with `dhcpcd`, `autossh`, `systemd`)
- Root access
- A VPS with SSH access (only for step 5)

## Install

```bash
git clone https://github.com/<you>/ghostbox.git
cd ghostbox
chmod +x ghostbox.sh
```

## Usage

```bash
sudo ./ghostbox.sh
```

Follow the prompts. It verifies each step and prints a summary.

## Example session

```
=========================================
  DROP BOX STEALTH CONFIGURATOR
=========================================

Target MAC address (e.g., aa:bb:cc:dd:ee:ff): a4:5e:60:12:34:56
Target hostname (e.g., laptop-jdoe-01): laptop-jdoe-02
Interface name (default: eth0): eth0

Spoof DHCP as Windows? [Y/n]: Y
Set TTL to 128 (Windows-like)? [Y/n]: Y
Disable TCP timestamps? [Y/n]: Y

-----------------------------------------
  APPLYING...
-----------------------------------------

[1/5] Setting MAC to a4:5e:60:12:34:56 on eth0
      ✓ MAC set: a4:5e:60:12:34:56
[2/5] Setting hostname to laptop-jdoe-02
      ✓ Hostname set: laptop-jdoe-02
[3/5] Applying sysctl settings
      ✓ sysctl applied
[4/5] Spoofing DHCP as Windows
      ✓ DHCP spoofing active
[5/5] Configuring autossh
      ✓ Tunnel running

=========================================
  DONE
=========================================
```

## Reverting

```bash
# MAC
sudo ip link set eth0 down
sudo ip link set eth0 address <original-mac>
sudo ip link set eth0 up

# Hostname
sudo hostnamectl set-hostname <original>

# Sysctl
sudo rm /etc/sysctl.d/90-stealth.conf
sudo sysctl --system

# DHCP
sudo cp /etc/dhcpcd.conf.bak /etc/dhcpcd.conf
sudo systemctl restart dhcpcd

# Tunnel
sudo systemctl disable --now stealth-tunnel
sudo rm /etc/systemd/system/stealth-tunnel.service
sudo systemctl daemon-reload
```

## Notes

- **Clone a device that's offline.** If the real device is still on the network with the same MAC, you'll get MAC flapping alerts.
- **Recon first.** Before running, map the target network: `arp -a`, `nmap -sn`, check switch ARP tables. You need a valid MAC + hostname to clone.
- **DHCP PRL.** The script uses a generic Windows PRL. For maximum fidelity, capture the real device's DHCP Discover with `tcpdump -i eth0 port 67` and use its exact Option 55 values.
- **TCP option order** is not spoofed — it's hardcoded in the Linux kernel. Most SOCs aren't running p0f passively, so this is acceptable. If you need to cover it, route through a TCP proxy.
- **Not persistent across reboots** except the sysctl and systemd tunnel. Re-run the script after a reboot.

## Disclaimer

For authorized red team engagements and bug bounty work only. You are responsible for having written permission to test any network.
```

