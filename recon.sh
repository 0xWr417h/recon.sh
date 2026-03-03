#!/bin/bash
# =============================================================================
# recon.sh -- two-stage network recon: host discovery + targeted nmap enum
#
# Stage 1: fping ICMP sweep (or arp-scan fallback for local subnets)
# Stage 2: nmap fast all-ports sweep per live host
# Stage 3: nmap -sC -sV against only confirmed open ports
#
# Usage:
#   ./recon.sh <subnet>                        # e.g. 192.168.1.0/24
#   ./recon.sh <subnet> --arp                  # force ARP sweep (local only)
#   ./recon.sh <subnet> --skip-deep            # fast sweep only, no -sC -sV
#   ./recon.sh <subnet> --ports 22,80,443      # custom ports for deep scan
#   ./recon.sh <subnet> --rate 1000            # throttle (default: 5000)
#   ./recon.sh <subnet> --outdir /tmp/recon    # custom output directory
#
# Requirements:
#   fping, nmap          -- always required
#   arp-scan             -- only needed for --arp flag
#
# Noise profile:
#   fping:     ICMP echo to each host -- visible on wire + IDS
#   arp-scan:  ARP broadcasts -- local segment only, no IP-layer trace
#   nmap fast: high-rate SYN sweep -- loud, will trigger IDS/EDR
#   nmap deep: targeted -sC -sV -- loud, sends exploit-adjacent probes
#
# License: MIT
# =============================================================================

set -uo pipefail

# ── Defaults ───────────────
SUBNET=""
USE_ARP=false
SKIP_DEEP=false
CUSTOM_PORTS=""
MIN_RATE=5000
OUTDIR=""

# Return values from functions (avoids mixing with stdout)
LIVE_HOSTS_FILE=""
FAST_OUT_BASE=""
OPEN_PORTS=""

# ── Colors ──────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
GRAY='\033[0;90m'
NC='\033[0m'

# ── Banner ───────────────────
banner() {
    echo ""
    echo -e "${CYAN}  recon.sh${NC}"
    echo -e "${GRAY}  host discovery + two-stage nmap enum${NC}"
    echo ""
}

# ── Usage ────────────────────
usage() {
    echo -e "Usage: $0 <subnet/CIDR> [options]"
    echo ""
    echo "Options:"
    echo "  --arp              Use arp-scan instead of fping (local subnet, needs root)"
    echo "  --skip-deep        Fast port sweep only, skip -sC -sV stage"
    echo "  --ports <list>     Comma-separated ports for deep scan instead of auto-detected"
    echo "  --rate <int>       nmap --min-rate value (default: 5000)"
    echo "  --outdir <path>    Output directory (default: ./recon_YYYYMMDD_HHMMSS)"
    echo ""
    echo "Examples:"
    echo "  $0 192.168.1.0/24"
    echo "  $0 192.168.1.0/24 --arp"
    echo "  $0 192.168.1.0/24 --skip-deep --rate 1000"
    echo "  $0 192.168.1.0/24 --ports 22,80,443,8080"
    exit 1
}

# ── Arg parsing ──────────────
[[ $# -lt 1 ]] && usage

SUBNET="$1"
shift

while [[ $# -gt 0 ]]; do
    case "$1" in
        --arp)        USE_ARP=true ;;
        --skip-deep)  SKIP_DEEP=true ;;
        --ports)      CUSTOM_PORTS="$2"; shift ;;
        --rate)       MIN_RATE="$2"; shift ;;
        --outdir)     OUTDIR="$2"; shift ;;
        *) echo -e "${RED}[!] Unknown option: $1${NC}"; usage ;;
    esac
    shift
done

# ── Dependency check ─────────
check_deps() {
    local missing=()
    command -v fping &>/dev/null || missing+=("fping")
    command -v nmap  &>/dev/null || missing+=("nmap")
    if $USE_ARP; then
        command -v arp-scan &>/dev/null || missing+=("arp-scan")
    fi
    if [[ ${#missing[@]} -gt 0 ]]; then
        echo -e "${RED}[!] Missing dependencies: ${missing[*]}${NC}"
        echo -e "${GRAY}    Install with: sudo apt install ${missing[*]}${NC}"
        exit 1
    fi
}

# ── Output dir setup ──────────
setup_outdir() {
    if [[ -z "$OUTDIR" ]]; then
        OUTDIR="./recon_$(date +%Y%m%d_%H%M%S)"
    fi
    mkdir -p "$OUTDIR"
    echo -e "${YELLOW}[*] Output dir   : $OUTDIR${NC}"
}

# ── Stage 1: Host discovery ────────
discover_hosts() {
    LIVE_HOSTS_FILE="$OUTDIR/live_hosts.txt"

    if $USE_ARP; then
        echo -e "${YELLOW}[*] Method       : arp-scan (local subnet)${NC}"
        if [[ $EUID -ne 0 ]]; then
            echo -e "${RED}[!] arp-scan requires root. Re-run with sudo.${NC}"
            exit 1
        fi
        arp-scan --localnet 2>/dev/null \
            | awk '/^([0-9]{1,3}\.){3}[0-9]{1,3}\t/{print $1}' \
            > "$LIVE_HOSTS_FILE"
    else
        echo -e "${YELLOW}[*] Method       : fping ICMP sweep${NC}"
        fping -a -g "$SUBNET" 2>/dev/null > "$LIVE_HOSTS_FILE"
    fi

    local count
    count=$(wc -l < "$LIVE_HOSTS_FILE")

    if [[ "$count" -eq 0 ]]; then
        echo -e "${RED}[!] No live hosts found. Check subnet or try --arp.${NC}"
        exit 0
    fi

    echo -e "${GREEN}[*] Live hosts   : $count${NC}"
    echo ""
    cat "$LIVE_HOSTS_FILE" | sed 's/^/    /'
    echo ""
    echo -e "${YELLOW}[*] Saved        : $LIVE_HOSTS_FILE${NC}"
}

# ── Stage 2: Fast all-ports sweep ────────
fast_sweep() {
    FAST_OUT_BASE="$OUTDIR/nmap_fast"

    echo ""
    echo -e "${CYAN}[*] Stage 2: Fast all-ports sweep${NC}"
    echo -e "${YELLOW}[*] Command      : nmap -p- --min-rate $MIN_RATE -T4 --open -iL $LIVE_HOSTS_FILE${NC}"
    echo ""

    nmap -p- \
        --min-rate "$MIN_RATE" \
        -T4 \
        --open \
        -iL "$LIVE_HOSTS_FILE" \
        -oA "$FAST_OUT_BASE"

    echo ""
    echo -e "${GREEN}[*] Fast scan done. Results: ${FAST_OUT_BASE}.*${NC}"
}

# ── Parse open ports from fast scan ────────
parse_open_ports() {
    if [[ -n "$CUSTOM_PORTS" ]]; then
        OPEN_PORTS="$CUSTOM_PORTS"
        echo -e "${YELLOW}[*] Ports        : $OPEN_PORTS (custom)${NC}"
        return
    fi

    local gnmap="${FAST_OUT_BASE}.gnmap"

    if [[ ! -f "$gnmap" ]]; then
        echo -e "${RED}[!] Fast scan output not found: $gnmap${NC}"
        exit 1
    fi

    OPEN_PORTS=$(grep -oP '\d+/open' "$gnmap" \
        | cut -d'/' -f1 \
        | sort -un \
        | tr '\n' ',' \
        | sed 's/,$//')

    if [[ -z "$OPEN_PORTS" ]]; then
        echo -e "${RED}[!] No open ports found in fast sweep. Skipping deep scan.${NC}"
        SKIP_DEEP=true
        return
    fi

    echo -e "${YELLOW}[*] Open ports   : $OPEN_PORTS${NC}"
}

# ── Stage 3: Deep targeted scan ─────────
deep_scan() {
    local deep_out="$OUTDIR/nmap_deep"

    echo ""
    echo -e "${CYAN}[*] Stage 3: Deep scan on confirmed open ports${NC}"
    echo -e "${YELLOW}[*] Command      : nmap -sC -sV -p $OPEN_PORTS -iL $LIVE_HOSTS_FILE${NC}"
    echo ""

    nmap -sC -sV \
        -p "$OPEN_PORTS" \
        -iL "$LIVE_HOSTS_FILE" \
        -oA "$deep_out"

    echo ""
    echo -e "${GREEN}[*] Deep scan done. Results: ${deep_out}.*${NC}"
}

# ── Summary ────────────
print_summary() {
    local count
    count=$(wc -l < "$LIVE_HOSTS_FILE")

    echo ""
    echo -e "${CYAN}  ── Summary ──────────────────────────────────────${NC}"
	if $USE_ARP; then
    		echo -e "${YELLOW}  Subnet        : local interface (arp-scan)${NC}"
	else
    		echo -e "${YELLOW}  Subnet        : $SUBNET${NC}"
	fi  
    echo -e "${YELLOW}  Live hosts    : $count${NC}"
    echo -e "${YELLOW}  Open ports    : ${OPEN_PORTS:-none found}${NC}"
    echo -e "${YELLOW}  Output dir    : $OUTDIR${NC}"
    echo ""
    echo -e "${GRAY}  Files written:${NC}"
    ls "$OUTDIR" | sed 's/^/    /'
    echo ""
}

# ── Main ─────────
banner
check_deps
setup_outdir

echo -e "${YELLOW}[*] Target       : $SUBNET${NC}"

discover_hosts
fast_sweep
parse_open_ports

if ! $SKIP_DEEP; then
    deep_scan
else
    echo -e "${GRAY}[*] Skipping deep scan.${NC}"
fi

print_summary
