# shellcheck shell=bash
# Shared config handling for build-iso.sh, prepare-stick.sh and run.sh.
# Usage: source lib/config.sh; load_config "$ROOT"

info() { echo -e "\e[36m==> $*\e[0m"; }
warn() { echo -e "\e[33mWARNING: $*\e[0m" >&2; }
die()  { echo -e "\e[31mERROR: $*\e[0m" >&2; exit 1; }

# Creates config.env from config.env.example (random Wi-Fi password) if it is
# missing, then loads and validates it. Prints a summary with the PSK masked.
load_config() {
    local root="$1" cfg="$1/config.env" psk
    if [[ ! -f "$cfg" ]]; then
        info "No config.env yet - creating it from config.env.example with a random Wi-Fi password"
        psk="$(head -c 512 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9')"; psk="${psk:0:24}"
        sed "s/__RANDOM__/$psk/" "$root/config.env.example" >"$cfg"
        chmod 600 "$cfg"
        echo "    Edit $cfg to change SSID, SSH key, keyboard layout or timezone, then run again."
    fi
    # shellcheck source=/dev/null
    source "$cfg"
    : "${KEYMAP:=us}" "${TIMEZONE:=UTC}"
    [[ "$WIFI_SSID" =~ ^[A-Za-z0-9_-]{1,32}$ ]] || die "WIFI_SSID in $cfg: only [A-Za-z0-9_-], 1-32 characters"
    [[ "$WIFI_PSK"  =~ ^[A-Za-z0-9]{8,63}$ ]]   || die "WIFI_PSK in $cfg: 8-63 characters [A-Za-z0-9]"
    [[ "$WIN_USER"  =~ ^[A-Za-z0-9_-]{1,20}$ ]] || die "WIN_USER in $cfg: only [A-Za-z0-9_-], 1-20 characters"
    [[ "$AP_ADDR" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "AP_ADDR in $cfg is not an IPv4 address"
    [[ "$AP_NET" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]] || die "AP_NET in $cfg is not an IPv4 network (a.b.c.d/nn)"
    [[ "$KEYMAP" =~ ^[A-Za-z0-9_-]+$ ]] || die "KEYMAP in $cfg looks invalid (e.g. us, de, fr)"
    [[ "$TIMEZONE" =~ ^[A-Za-z0-9_+/-]+$ ]] || die "TIMEZONE in $cfg looks invalid (e.g. UTC, Europe/Berlin)"
    [[ -f "$SSH_PUBKEY_FILE" ]] || die "SSH public key $SSH_PUBKEY_FILE not found. Create one with 'ssh-keygen -t ed25519' or set SSH_PUBKEY_FILE in $cfg"
    SSH_PUBKEY="$(head -n1 "$SSH_PUBKEY_FILE")"
    [[ "$SSH_PUBKEY" != *"'"* && "$SSH_PUBKEY" == ssh-* ]] || die "$SSH_PUBKEY_FILE does not look like an SSH public key"
    echo "Config ($cfg):"
    echo "    Wi-Fi SSID      $WIFI_SSID"
    echo "    Wi-Fi password  ${WIFI_PSK:0:3}$(printf '%*s' $(( ${#WIFI_PSK} - 3 )) '' | tr ' ' '*') (${#WIFI_PSK} chars, full value in config.env)"
    echo "    AP network      $AP_NET (helper laptop $AP_ADDR)"
    echo "    SSH key         $SSH_PUBKEY_FILE (${SSH_PUBKEY%% *} ...${SSH_PUBKEY: -20})"
    echo "    Windows user    $WIN_USER"
    echo "    Keymap / TZ     $KEYMAP / $TIMEZONE"
}
