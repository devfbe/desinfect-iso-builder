#!/usr/bin/env bash
# Isolated Wi-Fi access point on the helper laptop for the machine under examination.
#
#   ./run.sh up [--nat] [--5g]   start the AP (default: NO internet, 2.4 GHz)
#        --nat: the patient may reach public internet addresses (not your LAN)
#        --5g:  5 GHz, channel 149 with 80 MHz (Intel cards usually may not
#               transmit on 36-48, "no IR"); transmit power limited to
#               14 dBm = 25 mW (SRD limit for 5725-5875 MHz in the EU)
#   ./run.sh down                stop the AP, remove all rules
#   ./run.sh status              state, clients, DHCP leases
#   ./run.sh interfaces          only list Wi-Fi interfaces and which one would be used
#
# Settings (environment): AP_IF=<interface>  AP_CHANNEL=<n>  AP_WIDTH=<20mhz|40mhz|80mhz>
#
# Isolation (own nftables table "inet desinfect", runs BEFORE everything else):
#   - patient -> this laptop: DHCP only
#   - patient -> LAN / VPN / all private networks: dropped
#   - with --nat: only public IPv4 targets via the uplink interface,
#     DNS is redirected to 9.9.9.9 (no access to local resolvers)
#   - IPv6 off
#   - this laptop -> patient (e.g. ssh): allowed
# Needs: NetworkManager (nmcli), nftables, iw, a Wi-Fi card with AP mode.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/config.sh
source "$ROOT/lib/config.sh"
# shellcheck source=lib/wifi.sh
source "$ROOT/lib/wifi.sh"

usage() { sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }
[[ $# -gt 0 ]] || usage
if [[ $EUID -ne 0 && "$1" != interfaces ]]; then
    echo "run.sh needs root for nftables and the access point - asking sudo."
    exec sudo --preserve-env=HOME,AP_IF,AP_CHANNEL,AP_WIDTH "$0" "$@"
fi
[[ -f "$ROOT/config.env" || "$1" == interfaces ]] || die "config.env missing - run ./build-iso.sh first (it creates config.env and the ISO with the same Wi-Fi password)"
# shellcheck source=/dev/null
[[ -f "$ROOT/config.env" ]] && source "$ROOT/config.env"

CON="desinfect-ap"
TABLE="desinfect"
STATE="/run/desinfect-ap.state"       # ip_forward before we started
IFSTATE="/run/desinfect-ap.interface" # interface the AP runs on
FW_COMMENT="desinfect-ap-dhcp"
PUBLIC_DNS="9.9.9.9"

# --- Wi-Fi interface selection ----------------------------------------------
# Prints: name|driver|ap|bands|connection for every Wi-Fi interface
list_wifi() {
    local i phy drv ap bands conn
    for i in $(iw dev 2>/dev/null | awk '/Interface/{print $2}'); do
        phy="$(cat "/sys/class/net/$i/phy80211/name" 2>/dev/null || echo '?')"
        drv="$(basename "$(readlink -f "/sys/class/net/$i/device/driver" 2>/dev/null)" 2>/dev/null || echo '?')"
        ap="$( (iw phy "$phy" info 2>/dev/null || true) | phy_ap_mode)"
        bands="$( (iw phy "$phy" info 2>/dev/null || true) | phy_bands)"
        conn="$(nmcli -t -f DEVICE,CONNECTION device 2>/dev/null | awk -F: -v d="$i" '$1==d{print $2}')"
        echo "$i|$drv|$ap|$bands|${conn:--}"
    done
}

choose_if() {  # $1 = need 5 GHz (0|1); sets IF, prints the decision
    local need5="$1" rows r name drv ap bands conn free="" busy="" why and5=""
    [[ $need5 -eq 1 ]] && and5=" and 5 GHz"
    shift
    mapfile -t rows < <(list_wifi)
    echo "Wi-Fi interfaces on this laptop:"
    [[ ${#rows[@]} -gt 0 ]] || die "no Wi-Fi interface found (iw dev lists nothing). Is the card switched on (rfkill list)?"
    for r in "${rows[@]}"; do
        IFS='|' read -r name drv ap bands conn <<<"$r"
        printf '    %-14s driver %-10s AP mode: %-3s  bands: %-12s connected: %s\n' "$name" "$drv" "$ap" "$bands" "$conn"
        [[ "$ap" == yes ]] || continue
        [[ $need5 -eq 0 || "$bands" == *5* ]] || continue
        if [[ "$conn" == - || "$conn" == "$CON" ]]; then free="${free:-$name}"; else busy="${busy:-$name}"; fi
    done
    if [[ -n "${AP_IF:-}" ]]; then
        IF="$AP_IF"; why="set by AP_IF"
        printf '%s\n' "${rows[@]}" | grep -q "^$IF|" || die "AP_IF=$IF is not a Wi-Fi interface (see the list above)"
    elif [[ -n "$free" ]]; then
        IF="$free"; why="supports AP mode$and5 and is not connected to another network"
    elif [[ -n "$busy" ]]; then
        IF="$busy"; why="supports AP mode$and5; it is connected now, that connection WILL DROP while the AP runs"
    else
        die "no Wi-Fi interface supports AP mode$and5$([[ -n $and5 ]] && echo " (try without --5g)"). A USB Wi-Fi stick with AP mode helps."
    fi
    echo "Chosen: $IF ($why)"
    echo "Override: AP_IF=<name> ./run.sh up${*:+ $*}"
}

nixosfw_open() {
    nft list table inet nixos-fw >/dev/null 2>&1 || return 0
    nixosfw_close
    nft add rule inet nixos-fw input-allow iifname "$IF" udp dport 67 accept comment "\"$FW_COMMENT\""
    echo "NixOS firewall detected: allowed DHCP (udp/67) on $IF"
}
nixosfw_close() {
    nft list table inet nixos-fw >/dev/null 2>&1 || return 0
    nft -a list chain inet nixos-fw input-allow | awk -v c="$FW_COMMENT" '$0 ~ c {print $NF}' |
        while read -r h; do nft delete rule inet nixos-fw input-allow handle "$h"; done
}

apply_nft() {  # $1 = 0|1 (nat), $2 = uplink
    local nat="$1" uplink="${2:-}"
    nft delete table inet "$TABLE" 2>/dev/null || true
    {
        echo "table inet $TABLE {"
        echo "  set private4 { type ipv4_addr; flags interval; elements = {"
        echo "    0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,"
        echo "    172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4 } }"
        echo "  chain input { type filter hook input priority filter - 10; policy accept;"
        echo "    iifname \"$IF\" ct state established,related accept"
        echo "    iifname \"$IF\" udp dport 67 accept"
        echo "    iifname \"$IF\" counter drop"
        echo "  }"
        echo "  chain forward { type filter hook forward priority filter - 10; policy accept;"
        echo "    iifname \"$IF\" meta nfproto ipv6 drop"
        echo "    oifname \"$IF\" meta nfproto ipv6 drop"
        if [[ $nat -eq 1 ]]; then
            echo "    iifname \"$IF\" oifname \"$uplink\" ip daddr != @private4 accept"
            echo "    iifname \"$uplink\" oifname \"$IF\" ct state established,related accept"
        fi
        echo "    iifname \"$IF\" counter drop"
        echo "    oifname \"$IF\" counter drop"
        echo "  }"
        if [[ $nat -eq 1 ]]; then
            echo "  chain prerouting { type nat hook prerouting priority dstnat - 10; policy accept;"
            echo "    iifname \"$IF\" meta l4proto { udp, tcp } th dport 53 dnat ip to $PUBLIC_DNS"
            echo "  }"
        fi
        echo "}"
    } | nft -f -
    echo "Isolation rules loaded (nftables table inet $TABLE)"
}

cmd_up() {
    local nat=0 five=0 band=bg chan="${AP_CHANNEL:-6}" width="${AP_WIDTH:-auto}"
    for a in "$@"; do
        case "$a" in
            --nat) nat=1 ;;
            --5g)  five=1; band=a; chan="${AP_CHANNEL:-149}"; width="${AP_WIDTH:-80mhz}" ;;
            *) die "unknown option: $a (see ./run.sh without arguments)" ;;
        esac
    done
    command -v nmcli >/dev/null || die "nmcli not found - run.sh needs NetworkManager"
    command -v nft >/dev/null || die "nft not found - run.sh needs nftables"
    choose_if "$five" "$@"
    if [[ -f "$IFSTATE" && "$(cat "$IFSTATE")" != "$IF" ]]; then
        die "the AP already runs on $(cat "$IFSTATE") - run ./run.sh down first"
    fi
    echo "Band: $([[ $five -eq 1 ]] && echo 5 || echo 2.4) GHz, channel $chan, width $width (override: AP_CHANNEL=, AP_WIDTH=, --5g)"

    local uplink=""
    if [[ $nat -eq 1 ]]; then
        uplink="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' || true)"
        [[ -n "$uplink" && "$uplink" != "$IF" ]] || die "no uplink found for --nat (LAN cable or second Wi-Fi needed)"
        [[ "$uplink" != tailscale* && "$uplink" != wg* && "$uplink" != tun* ]] ||
            die "the default route goes through $uplink (VPN / exit node?) - refusing NAT"
        info "NAT ON: the patient may reach public addresses via $uplink, DNS -> $PUBLIC_DNS, never your LAN"
    else
        info "NAT OFF: the patient only gets DHCP from this laptop, nothing else (add --nat for internet)"
    fi

    [[ -f "$STATE" ]] || sysctl -n net.ipv4.ip_forward >"$STATE"
    echo "$IF" >"$IFSTATE"

    # Isolate first, then start the AP
    apply_nft "$nat" "$uplink"
    nixosfw_open

    nmcli connection delete "$CON" >/dev/null 2>&1 || true
    nmcli connection add type wifi ifname "$IF" con-name "$CON" autoconnect no \
        ssid "$WIFI_SSID" mode ap \
        802-11-wireless.band "$band" 802-11-wireless.channel "$chan" \
        802-11-wireless.channel-width "$width" \
        wifi-sec.key-mgmt wpa-psk wifi-sec.proto rsn \
        wifi-sec.pairwise ccmp wifi-sec.group ccmp wifi-sec.psk "$WIFI_PSK" \
        ipv4.method shared ipv4.addresses "$AP_ADDR/${AP_NET#*/}" \
        ipv6.method disabled >/dev/null
    info "Starting AP \"$WIFI_SSID\" on $IF"
    nmcli connection up "$CON"
    if [[ $five -eq 1 ]]; then
        if iw dev "$IF" set txpower limit 1400 2>/dev/null; then
            info "Transmit power limited to 14 dBm (25 mW)"
        else
            warn "could not limit transmit power ($(iw dev "$IF" info | grep -o 'txpower.*'))"
        fi
    fi
    cmd_status
}

cmd_down() {
    IF="$(cat "$IFSTATE" 2>/dev/null || echo "${AP_IF:-}")"
    echo "Stopping AP${IF:+ on $IF}"
    nmcli connection down "$CON" >/dev/null 2>&1 || true
    nmcli connection delete "$CON" >/dev/null 2>&1 || true
    [[ -n "$IF" ]] && nixosfw_close
    nft delete table inet "$TABLE" 2>/dev/null || true
    if [[ -f "$STATE" ]]; then
        sysctl -qw net.ipv4.ip_forward="$(cat "$STATE")"
        rm -f "$STATE"
    fi
    rm -f "$IFSTATE"
    info "AP stopped, rules removed (ip_forward=$(sysctl -n net.ipv4.ip_forward)). NetworkManager reconnects your normal Wi-Fi by itself."
}

cmd_status() {
    IF="${IF:-$(cat "$IFSTATE" 2>/dev/null || true)}"
    echo
    if nmcli -t -f NAME connection show --active | grep -qx "$CON"; then
        echo "AP:        ACTIVE  ($WIFI_SSID on $IF, $AP_ADDR)"
    else
        echo "AP:        off"
    fi
    if nft list table inet "$TABLE" >/dev/null 2>&1; then
        if nft list chain inet "$TABLE" prerouting >/dev/null 2>&1; then
            echo "Isolation: active, NAT ON"
        else
            echo "Isolation: active, NAT OFF"
        fi
    else
        echo -e "Isolation: \e[31mMISSING\e[0m"
        if nmcli -t -f NAME connection show --active | grep -qx "$CON"; then
            echo -e "\e[31mWARNING: the AP runs without isolation - run './run.sh down' or './run.sh up' again now!\e[0m"
        fi
    fi
    [[ -n "$IF" ]] || return 0
    echo "Clients:"
    iw dev "$IF" station dump 2>/dev/null | awk '/^Station/{print "  " $2}'
    echo "DHCP leases:"
    awk '{print "  " $3 "  " $2 "  " $4}' "/var/lib/NetworkManager/dnsmasq-$IF.leases" 2>/dev/null || true
}

case "${1:-}" in
    up)         shift; cmd_up "$@" ;;
    down)       cmd_down ;;
    status)     cmd_status ;;
    interfaces) choose_if 0 ;;
    *) usage ;;
esac
