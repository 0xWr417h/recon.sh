# recon.sh

Two-stage network reconnaissance script for pentest engagements. Fast host discovery followed by targeted nmap enumeration -- no wasted time scanning dead hosts or running deep scans against all 65535 ports blind.

## Workflow
```
Stage 1: Host discovery    fping ICMP sweep or arp-scan
           ↓
Stage 2: Fast port sweep   nmap -p- --min-rate 5000 (all ports, no service detection)
           ↓
Stage 3: Deep enum         nmap -sC -sV against confirmed open ports only
```

## Why two-stage nmap?

Running `nmap -sC -sV -p-` in one shot against a subnet is slow and loud. The two-stage approach:

- Stage 2 finds every open port quickly with no service detection overhead
- Stage 3 runs scripts and version detection only against ports that are actually open
- Result: complete enumeration in a fraction of the time, with targeted output

This is the methodology used in most professional pentest reports and HTB/OSCP writeups.

## Requirements
```bash
sudo apt install fping nmap          # always required
sudo apt install arp-scan            # only needed for --arp flag
```

## Usage
```bash
# Basic fping sweep + full two-stage nmap
sudo ./recon.sh 192.168.1.0/24

# ARP sweep instead of fping (local subnet only, more reliable on flat networks)
sudo ./recon.sh 192.168.1.0/24 --arp

# Discovery + fast sweep only, skip -sC -sV
sudo ./recon.sh 192.168.1.0/24 --skip-deep

# Throttle for quieter runs
sudo ./recon.sh 192.168.1.0/24 --rate 1000

# Custom ports for deep scan instead of auto-detected
sudo ./recon.sh 192.168.1.0/24 --ports 22,80,443,8080

# Custom output directory
sudo ./recon.sh 192.168.1.0/24 --outdir /tmp/engagement1
```

## Parameters

| Flag | Default | Description |
|---|---|---|
| `<subnet>` | required | Target subnet in CIDR notation |
| `--arp` | off | Use arp-scan instead of fping (local subnet only, requires root) |
| `--skip-deep` | off | Run fast port sweep only, skip -sC -sV stage |
| `--ports <list>` | auto | Comma-separated port list for deep scan instead of auto-detected open ports |
| `--rate <int>` | 5000 | nmap `--min-rate` value -- lower for quieter runs |
| `--outdir <path>` | `./recon_YYYYMMDD_HHMMSS` | Output directory |

## Output

Every run creates a timestamped directory containing:

| File | Contents |
|---|---|
| `live_hosts.txt` | One IP per line -- usable with `nmap -iL` or any other tool |
| `nmap_fast.nmap` | Fast all-ports sweep, human-readable |
| `nmap_fast.gnmap` | Fast sweep, grepable format |
| `nmap_fast.xml` | Fast sweep, XML format |
| `nmap_deep.nmap` | Deep -sC -sV scan, human-readable |
| `nmap_deep.gnmap` | Deep scan, grepable format |
| `nmap_deep.xml` | Deep scan, XML format |

## Chaining with other tools
```bash
# Feed live hosts into netexec
cat ./recon_*/live_hosts.txt | xargs -I{} nxc smb {}

# Feed live hosts into a follow-up nmap with custom flags
nmap -sU -p 161 -iL ./recon_*/live_hosts.txt

# Parse deep scan XML with a reporting tool
xsltproc ./recon_*/nmap_deep.xml -o report.html
```

## Detection

This script is not stealthy.

- fping sends ICMP echo to every host in the subnet -- visible on wire and IDS
- arp-scan sends ARP broadcasts -- local segment only, no IP-layer trace, but logged by network monitoring
- nmap fast sweep is a high-rate SYN flood across all 65535 ports -- will trigger IDS/EDR
- nmap deep scan sends exploit-adjacent probes via -sC scripts

Use `--rate` to throttle and consider `-T2` or `-T1` in the nmap calls for quieter engagements.

## License

MIT