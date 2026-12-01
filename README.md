![Ghostbox Banner](./ghostbox-banner.png)

# Ghostbox

Interactive drop box fingerprinting setup for Kali Linux.

## What it does
This is a oneshot script makes it very difficult for SOC teams to see your traffic of your dropboxes + OS fingerprinting + MAC address + DHCP  

| Step | Action | Defeats |
|------|--------|---------|
| 1 | Clones a target MAC address | arpwatch, new-MAC alerts, switch MAC flapping |
| 2 | Sets hostname to match target | mDNS, LLMNR, SMB name resolution, NAC |
| 3 | Applies sysctl (TTL=128, no timestamps) | p0f, Nmap -O, JA4T |
| 4 | Spoofs DHCP vendor + PRL as Windows | FingerBank, PacketFence, Infoblox, NDR |
| 5 | Optional: autossh reverse tunnel to VPS | C2 without WireGuard/Tailscale signature |

## Persistence

Everything survives reboots:

| Setting | Mechanism |
|---------|-----------|
| MAC | `ghostbox-mac.service` (systemd oneshot) |
| Hostname | `hostnamectl` → `/etc/hostname` |
| Sysctl | `/etc/sysctl.d/90-stealth.conf` |
| DHCP | `/etc/dhcpcd.conf` |
| Tunnel | `stealth-tunnel.service` (systemd) |

Original MAC and hostname are saved to `/etc/ghostbox/` on first run for easy revert.

## Requirements

- Kali Linux (or any Debian-based with `dhcpcd`, `autossh`, `systemd`)
- Root access
- A VPS with SSH access (only for the tunnel)

## Install

```bash
git clone https://github.com/ShadeXploit/Ghostbox.git
cd ghostbox
chmod +x ghostbox.sh
```

## Usage

```bash
sudo ./ghostbox.sh
```

### Menu

```
=========================================
  GHOSTBOX
=========================================
  1) Full setup (MAC + host + sysctl + DHCP + tunnel)
  2) Change MAC only
  3) Change hostname only
  4) Show current status
  5) Revert everything
  0) Quit
=========================================
```

- **1** — Full interactive setup. Asks for MAC, hostname, interface, DHCP spoof, sysctl, and optional tunnel.
- **2** — Swap to a different MAC without touching anything else. Useful mid-engagement if the cloned device comes back online.
- **3** — Swap hostname only.
- **4** — Shows current MAC, hostname, TTL, timestamps, DHCP status, persistence status, tunnel status.
- **5** — Restores original MAC and hostname, removes all stealth configs and services.

## Example session

```
=========================================
  GHOSTBOX
=========================================
  1) Full setup (MAC + host + sysctl + DHCP + tunnel)
  2) Change MAC only
  3) Change hostname only
  4) Show current status
  5) Revert everything
  0) Quit
=========================================
  Select: 1

Target MAC address (e.g., aa:bb:cc:dd:ee:ff): a4:5e:60:12:34:56
Target hostname (e.g., laptop-jdoe-01): laptop-jdoe-02
Interface name (default: eth0): eth0

Spoof DHCP as Windows? [Y/n]: Y
Set TTL to 128 + disable timestamps? [Y/n]: Y

-----------------------------------------
  APPLYING...
-----------------------------------------

Setting MAC to a4:5e:60:12:34:56 on eth0
      ✓ MAC set: a4:5e:60:12:34:56
      ✓ Persisted (survives reboot)
Setting hostname to laptop-jdoe-02
      ✓ Hostname set: laptop-jdoe-02
      ✓ Persisted (hostnamectl writes /etc/hostname)
[3/5] Applying sysctl
      ✓ sysctl applied (persists via /etc/sysctl.d/)
[4/5] Spoofing DHCP as Windows
      ✓ DHCP spoofing active (persists via /etc/dhcpcd.conf)

Set up autossh reverse tunnel? [y/N]: Y
[5/5] Configuring autossh
  VPS hostname/IP: 203.0.113.5
  VPS SSH user: root
  VPS SSH port (default 22): 22
  Remote port to expose (default 4444): 4444
  Local port to listen on (default 4444): 4444
  SSH key path (default /root/.ssh/id_ed25519): /root/.ssh/id_ed25519
      ✓ Tunnel running (persists via systemd)

=========================================
  CURRENT STATUS
=========================================
  Interface:  eth0
  MAC:        a4:5e:60:12:34:56
  Hostname:   laptop-jdoe-02
  TTL:        128
  Timestamps: 0
  DHCP:       Windows spoof active
  MAC persist:  yes (systemd)
  Tunnel:       enabled
```

## Files created

| Path | Purpose |
|------|---------|
| `/etc/ghostbox/original_mac` | Your real MAC (for revert) |
| `/etc/ghostbox/original_hostname` | Your real hostname (for revert) |
| `/etc/ghostbox/mac` | Currently set stealth MAC |
| `/etc/ghostbox/hostname` | Currently set stealth hostname |
| `/etc/systemd/system/ghostbox-mac.service` | MAC persistence on boot |
| `/etc/systemd/system/stealth-tunnel.service` | Tunnel persistence |
| `/etc/sysctl.d/90-stealth.conf` | TTL + timestamps |
| `/etc/dhcpcd.conf` | DHCP fingerprint (stealth block appended) |
| `/etc/dhcpcd.conf.bak` | Original DHCP config backup |

## Reverting

Just run the script and select option **5**. It restores everything from the saved originals and removes all services and config files.

## Notes

- **Clone a device that's offline.** If the real device is still on the network with the same MAC, you'll get MAC flapping alerts.
- **Recon first.** Before running, map the target network: `arp -a`, `nmap -sn`, check switch ARP tables. You need a valid MAC + hostname to clone.
- **DHCP PRL.** The script uses a generic Windows PRL. For maximum fidelity, capture the real device's DHCP Discover with `tcpdump -i eth0 port 67` and use its exact Option 55 values.
- **TCP option order** is not spoofed — it's hardcoded in the Linux kernel. Most SOCs aren't running p0f passively, so this is acceptable. If you need to cover it, route through a TCP proxy.

## Disclaimer

For authorized red team engagements and bug bounty work only. You are responsible for having written permission to test any network.
