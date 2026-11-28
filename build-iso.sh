#!/usr/bin/env bash
# Builds the desinfect live ISO with fresh signatures and rules and your local
# credentials (Wi-Fi of the access point, SSH key) from config.env.
#
#   ./build-iso.sh             -> result/iso/desinfect-live.iso
#   ./build-iso.sh --generic   -> without Wi-Fi, SSH key and signatures (safe to share)
#
# On first run it creates config.env (random Wi-Fi password). Needs Nix with
# flakes, internet for the signature download, about 15 GB free in /nix/store.
# The ISO itself never downloads anything later (works air-gapped).
#
# DO NOT share an ISO built without --generic: it contains your Wi-Fi password
# and lets your SSH key log in.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CACHE="$ROOT/cache"
# shellcheck source=lib/config.sh
source "$ROOT/lib/config.sh"

generic=0
case "${1:-}" in
    --generic) generic=1 ;;
    -h|--help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    "") ;;
    *) die "unknown option: $1 (see ./build-iso.sh --help)" ;;
esac
command -v nix >/dev/null || die "nix not found. Install it: https://nixos.org/download (then enable flakes: experimental-features = nix-command flakes)"
nix --version
command -v jq >/dev/null || die "jq not found (needed to write the build settings)"

if [[ $generic -eq 1 ]]; then
    info "Generic build: no Wi-Fi credentials, no SSH key, no signatures or rules"
    unset DESINFECT_LOCAL
    nix build "$ROOT#iso" --out-link "$ROOT/result" -L
    ls -la "$ROOT"/result/iso/
    exit 0
fi

load_config "$ROOT"

# --- ClamAV signatures (freshclam, incremental) ----------------------------
mkdir -p "$CACHE/clamav-db"
cat >"$CACHE/freshclam.conf" <<EOF
DatabaseDirectory $CACHE/clamav-db
DatabaseMirror database.clamav.net
Foreground yes
EOF
info "Updating ClamAV signatures in $CACHE/clamav-db (only changes are downloaded)"
CLAMAV="$(nix build --no-link --print-out-paths nixpkgs#clamav | head -1)"
if ! "$CLAMAV/bin/freshclam" --config-file="$CACHE/freshclam.conf" --log="$CACHE/freshclam.log"; then
    [[ -f "$CACHE/clamav-db/main.cvd" || -f "$CACHE/clamav-db/main.cld" ]] || die "freshclam failed and there is no older database"
    warn "freshclam failed (rate limit / offline?), using the existing database"
fi
for db in "$CACHE"/clamav-db/*.c[vl]d; do
    echo "    $(basename "$db"): $("$CLAMAV/bin/sigtool" --info="$db" 2>/dev/null | awk -F': ' '/^Version|^Build time/{printf "%s %s  ", $1, $2}')"
done
# Only the databases go into the ISO (no lock or state files)
DB="$CACHE/clamav-db-iso"
rm -rf "$DB"; mkdir -p "$DB"
cp "$CACHE"/clamav-db/*.cvd "$CACHE"/clamav-db/*.cld "$DB"/ 2>/dev/null || true
ls "$DB"/*.c[vl]d >/dev/null || die "no ClamAV database"

# --- Rules: signature-base (YARA), Sigma, Chainsaw mappings ----------------
RULES="$CACHE/rules"
fetch_repo() {  # $1 target name, $2 GitHub owner/repo, $3 branch
    local dst="$RULES/$1" zip="$CACHE/$1.zip"
    if [[ -d "$dst" && -z "$(find "$dst" -maxdepth 0 -mtime +1)" ]]; then
        echo "    $2: cached copy is younger than a day, keeping it ($dst)"; return 0
    fi
    info "Downloading $2 ($3)"
    curl -fL --retry 3 -o "$zip" "https://github.com/$2/archive/refs/heads/$3.zip"
    rm -rf "$dst" "$RULES/.tmp"; mkdir -p "$RULES/.tmp"
    unzip -q "$zip" -d "$RULES/.tmp"
    mv "$RULES/.tmp"/*/ "$dst"
    rm -rf "$RULES/.tmp" "$zip"
}
mkdir -p "$RULES"
fetch_repo signature-base Neo23x0/signature-base master
fetch_repo sigma SigmaHQ/sigma master
fetch_repo chainsaw WithSecureLabs/chainsaw master
# Only what is needed (space in the ISO)
find "$RULES/sigma" -mindepth 1 -maxdepth 1 ! -name rules -exec rm -rf {} +
find "$RULES/chainsaw" -mindepth 1 -maxdepth 1 ! -name mappings ! -name rules -exec rm -rf {} +
find "$RULES/signature-base" -mindepth 1 -maxdepth 1 ! -name yara ! -name iocs -exec rm -rf {} +
echo "    signature-base: $(find "$RULES/signature-base/yara" -name '*.yar' | wc -l) YARA files"
echo "    sigma:          $(find "$RULES/sigma/rules" -name '*.yml' | wc -l) rules"

# --- local settings -> JSON (in cache/, never committed) --------------------
LOCAL="$CACHE/local.json"
jq -n \
    --arg ssid "$WIFI_SSID" --arg psk "$WIFI_PSK" \
    --arg key "$SSH_PUBKEY" \
    --arg db "$DB" --arg rules "$RULES" \
    --arg keymap "$KEYMAP" --arg tz "$TIMEZONE" \
    --arg built "$(date -Iseconds)" \
    '{wifiSsid:$ssid, wifiPsk:$psk, sshPubkey:$key, clamavDb:$db, rulesDir:$rules,
      keymap:$keymap, timezone:$tz, builtAt:$built}' >"$LOCAL"
chmod 600 "$LOCAL"
echo "Build settings written to $LOCAL (contains the Wi-Fi password, mode 600)"

info "Building the ISO (the first build downloads/compiles a lot and takes a while)"
DESINFECT_LOCAL="$LOCAL" nix build "$ROOT#iso" --impure --out-link "$ROOT/result" -L
ISO="$(ls "$ROOT"/result/iso/*.iso)"
echo
info "Done: $ISO ($(du -h "$ISO" | cut -f1))"
echo "    Next: ./prepare-stick.sh /dev/sdX   (writes Ventoy, this ISO and the Windows helpers)"
echo "    Do not share this ISO: it contains your Wi-Fi password and SSH key."
