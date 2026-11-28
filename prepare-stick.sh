#!/usr/bin/env bash
# Prepares a USB stick for the cleanup:
#   - Ventoy (UEFI + legacy, Secure Boot support) -> boots any ISO
#   - /iso/               : live ISO(s), e.g. the desinfect ISO from ./build-iso.sh
#   - /DESINFECT-WINDOWS/ : ENABLE-SSH.cmd / DISABLE-SSH.cmd / BITLOCKER-KEY.cmd,
#                           OpenSSH-Win64.zip and cleanup tools (all offline)
#
# Usage (as a normal user, sudo is asked for when needed):
#   ./prepare-stick.sh /dev/sdX [--iso file.iso]...      # ERASES and formats the stick
#   ./prepare-stick.sh /dev/sdX --update [--iso ...]     # only write what changed
#        Every file on the stick is hashed and compared (the stick was plugged into
#        an infected machine, so nothing there is trusted). --fast skips hashing
#        the large ISOs and only compares their size.
#   ./prepare-stick.sh --dry-run                         # only render to cache/stage
#   ./prepare-stick.sh --list                            # show candidate USB disks
set -euo pipefail
shopt -u patsub_replacement 2>/dev/null || true

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CACHE="$ROOT/cache"
# shellcheck source=lib/config.sh
source "$ROOT/lib/config.sh"
# shellcheck source=lib/stick.sh
source "$ROOT/lib/stick.sh"

usage() {
    sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
    exit 1
}
list_usb() {
    echo "Removable / USB disks:"
    lsblk -dpno NAME,SIZE,TRAN,RM,MODEL | awk '$3=="usb" || $4=="1" {m=$0; sub(/^([^ ]+ +){4}/, "", m); printf "    %-12s %-8s %-4s %s\n", $1, $2, $3, m}'
    echo "(Internal disks are never accepted.)"
}

# --- Arguments ---------------------------------------------------------------
DEV=""; UPDATE=0; DRYRUN=0; FAST=0; ISOS=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --iso)    [[ -f "${2:-}" ]] || die "ISO not found: ${2:-}"; ISOS+=("$(realpath "$2")"); shift 2 ;;
        --update) UPDATE=1; shift ;;
        --dry-run) DRYRUN=1; shift ;;
        --fast)   FAST=1; shift ;;
        --verify) shift ;;   # old flag, verifying is the default now
        --list)   list_usb; exit 0 ;;
        -h|--help) usage ;;
        /dev/*)   DEV="$1"; shift ;;
        *) die "unknown argument: $1" ;;
    esac
done
if [[ $DRYRUN -eq 0 ]]; then
    [[ -n "$DEV" ]] || { list_usb; echo; usage; }
    [[ -b "$DEV" ]] || die "$DEV is not a block device"
    [[ "$(lsblk -dno TYPE "$DEV")" == disk ]] || die "$DEV is not a whole disk (did you give a partition? use e.g. /dev/sdb, not /dev/sdb1)"
fi

# Take the ISO built in this repo, if there is one
if [[ ${#ISOS[@]} -eq 0 ]]; then
    for f in "$ROOT"/result/iso/*.iso; do [[ -f "$f" ]] && ISOS+=("$(realpath "$f")"); done
    if [[ ${#ISOS[@]} -gt 0 ]]; then echo "Using the ISO from ./build-iso.sh: ${ISOS[*]}"
    else warn "no ISO given and none built yet (./build-iso.sh) - the stick gets only the Windows helpers"; fi
fi

# --- Safety checks -----------------------------------------------------------
if [[ $DRYRUN -eq 0 ]]; then
TRAN="$(lsblk -dno TRAN "$DEV" | tr -d ' ')"
RM="$(lsblk -dno RM "$DEV" | tr -d ' ')"
echo "Target: $DEV  $(lsblk -dno SIZE,MODEL "$DEV")  (transport ${TRAN:-?}, removable $RM)"
[[ "$TRAN" == usb || "$RM" == 1 ]] || die "$DEV is neither USB nor removable (TRAN=$TRAN RM=$RM) - aborted."
# Not part of the running system
if lsblk -lnpo MOUNTPOINTS "$DEV" | grep -qE '^(/|/boot|/nix|/home)$'; then
    die "$DEV holds system mount points - aborted."
fi
fi

# --- Configuration -----------------------------------------------------------
load_config "$ROOT"

# --- Downloads (cache) -------------------------------------------------------
mkdir -p "$CACHE"
ZIP="$CACHE/OpenSSH-Win64.zip"
if [[ ! -s "$ZIP" ]]; then
    info "Downloading Win32-OpenSSH (latest release)"
    url="$(curl -fsSL https://api.github.com/repos/PowerShell/Win32-OpenSSH/releases/latest |
           jq -r '.assets[] | select(.name=="OpenSSH-Win64.zip") | .browser_download_url')"
    [[ "$url" == https://* ]] || die "download URL for OpenSSH-Win64.zip not found"
    curl -fL --retry 3 -o "$ZIP.part" "$url"
    unzip -tq "$ZIP.part" >/dev/null || die "ZIP is broken"
    mv "$ZIP.part" "$ZIP"
fi

# Signatures age quickly: after MAXAGE days we ask the server again.
# The file is only replaced if it really changed (If-Modified-Since + content
# comparison) - so the stick sync stays quiet as well.
fetch() {  # $1 URL, $2 target file, $3 max age in days, $4 type check (iso|pe|zip)
    local url="$1" dst="$2" age="$3" kind="$4" stamp="$2.checked"
    if [[ -s "$dst" && -f "$stamp" && -z "$(find "$stamp" -mtime +"$age")" ]]; then
        echo "    $(basename "$dst"): checked less than $age day(s) ago, using the cached copy"; return 0
    fi
    info "Checking $(basename "$dst")"
    rm -f "$dst.part"
    local since=(); [[ -s "$dst" ]] && since=(-z "$dst")
    curl -fL -R --retry 3 "${since[@]}" -A 'Mozilla/5.0' -o "$dst.part" "$url" || die "download failed: $url"
    if [[ ! -s "$dst.part" ]]; then  # 304 Not Modified
        rm -f "$dst.part"; touch "$stamp"; echo "    unchanged (server says not modified)"; return 0
    fi
    case "$kind" in
        iso) file -b "$dst.part" | grep -q 'ISO 9660' || die "$dst: not an ISO" ;;
        pe)  file -b "$dst.part" | grep -q 'PE32'     || die "$dst: not a Windows EXE" ;;
        zip) unzip -tq "$dst.part" >/dev/null         || die "$dst: ZIP is broken" ;;
    esac
    if [[ -s "$dst" ]] && cmp -s "$dst" "$dst.part"; then
        rm -f "$dst.part"; echo "    unchanged (same content)"
    else
        mv "$dst.part" "$dst"; echo "    new version"
    fi
    touch "$stamp"
}
TOOLS="$CACHE/windows-tools"
mkdir -p "$CACHE/iso" "$TOOLS"
if [[ $DRYRUN -eq 0 ]]; then
    fetch https://rescuedisk.s.kaspersky-labs.com/updatable/2018/krd.iso "$CACHE/iso/kaspersky-rescue-disk.iso" 2 iso
    fetch https://devbuilds.s.kaspersky-labs.com/devbuilds/KVRT/latest/full/KVRT.exe "$TOOLS/KVRT.exe" 1 pe
    fetch https://downloads.malwarebytes.com/file/adwcleaner "$TOOLS/AdwCleaner.exe" 7 pe
    fetch "https://go.microsoft.com/fwlink/?LinkID=121721&arch=x64" "$TOOLS/Defender-signatures-mpam-fe.exe" 1 pe
    for z in Autoruns ProcessExplorer TCPView; do
        fetch "https://download.sysinternals.com/files/$z.zip" "$TOOLS/$z.zip" 30 zip
    done
    ISOS+=("$CACHE/iso/kaspersky-rescue-disk.iso")
fi

# --- Render the Windows files ------------------------------------------------
STAGE="$(mktemp -d)"
MNT="$(mktemp -d)"
cleanup() {
    mountpoint -q "$MNT" && sudo umount "$MNT"
    rm -rf "$STAGE"; rmdir "$MNT" 2>/dev/null || true
}
trap cleanup EXIT

OPENSSH_SHA256="$(sha256sum "$ZIP" | cut -d" " -f1 | tr a-f A-F)"
render() {  # $1 source, $2 target, $3 bom|nobom
    local c; c="$(<"$1")"
    c="${c//__WIFI_SSID__/$WIFI_SSID}"
    c="${c//__WIFI_PSK__/$WIFI_PSK}"
    c="${c//__AP_ADDR__/$AP_ADDR}"
    c="${c//__AP_NET__/$AP_NET}"
    c="${c//__SSH_PUBKEY__/$SSH_PUBKEY}"
    c="${c//__WIN_USER__/$WIN_USER}"
    c="${c//__OPENSSH_SHA256__/$OPENSSH_SHA256}"
    # Windows PowerShell 5.1 needs a BOM for UTF-8, plus CRLF line endings
    { [[ "$3" == bom ]] && printf '\xEF\xBB\xBF'; printf '%s\n' "$c"; } | sed 's/$/\r/' >"$2"
}
W="$STAGE/DESINFECT-WINDOWS"
mkdir -p "$W"
render "$ROOT/windows/enable-ssh.ps1"  "$W/enable-ssh.ps1"  bom
render "$ROOT/windows/disable-ssh.ps1" "$W/disable-ssh.ps1" bom
render "$ROOT/windows/ENABLE-SSH.cmd"  "$W/ENABLE-SSH.cmd"  nobom
render "$ROOT/windows/DISABLE-SSH.cmd" "$W/DISABLE-SSH.cmd" nobom
render "$ROOT/windows/bitlocker-key.ps1" "$W/bitlocker-key.ps1" bom
render "$ROOT/windows/BITLOCKER-KEY.cmd"  "$W/BITLOCKER-KEY.cmd"  nobom
cp "$ZIP" "$W/OpenSSH-Win64.zip"
if grep -l '__[A-Z_]*__' "$W"/*.ps1 "$W"/*.cmd; then die "placeholders left over (see above)"; fi
cat >"$W/README.txt" <<EOF
Temporary SSH access for remote analysis
========================================
1. Double-click ENABLE-SSH.cmd, confirm the UAC prompt.
   -> installs OpenSSH, creates the admin "$WIN_USER" (key login only),
      connects to the Wi-Fi "$WIFI_SSID", shows the IP address.
2. When done: DISABLE-SSH.cmd - removes all of it again.
Logs go to logs\\ on this stick.

BITLOCKER-KEY.cmd: writes BitLocker status and recovery keys to keys\\ on
   this stick, then offers a FULL shutdown (needed so Linux can open the disk).
   WARNING: delete keys\\ after the work!

Tools in tools\\ (all usable offline):
  Defender-signatures-mpam-fe.exe  update Defender signatures without internet
  AdwCleaner.exe                   adware / PUPs / browser hijackers (Malwarebytes)
  KVRT.exe                         Kaspersky Virus Removal Tool
  Autoruns.zip                     ALL autostarts, tasks, services, browser add-ons
  ProcessExplorer.zip, TCPView.zip running processes / network connections
Afterwards: Microsoft Defender full scan or offline scan (Settings > Virus &
threat protection > Scan options) - works with BitLocker too.
EOF
sed -i 's/$/\r/' "$W/README.txt"

if [[ $DRYRUN -eq 1 ]]; then
    rm -rf "$CACHE/stage"; cp -r "$STAGE" "$CACHE/stage"
    info "Dry run: rendered to $CACHE/stage"; ls -la "$CACHE/stage/DESINFECT-WINDOWS"
    exit 0
fi

info "Building Ventoy from nixpkgs (needs the unfree/insecure allowance)"
VENTOY="$(NIXPKGS_ALLOW_UNFREE=1 NIXPKGS_ALLOW_INSECURE=1 \
          nix build --impure --no-link --print-out-paths nixpkgs#ventoy)/bin/ventoy"

# --- Format the stick ----------------------------------------------------------
echo
lsblk -o NAME,SIZE,TRAN,MODEL,LABEL,MOUNTPOINTS "$DEV"
echo
if [[ $UPDATE -eq 0 ]]; then
    echo -e "\e[31mALL DATA ON $DEV WILL BE ERASED.\e[0m"
    read -rp "Type the device name ($DEV) to confirm: " ans
    [[ "$ans" == "$DEV" ]] || die "aborted."
    # Unmount mounted partitions
    for p in $(lsblk -lnpo NAME "$DEV" | tail -n +2); do
        mountpoint -q "$(findmnt -no TARGET "$p" 2>/dev/null || echo /nonexistent)" && sudo umount "$p"
    done
    info "Installing Ventoy on $DEV (GPT, Secure Boot on, label DESINFECT)"
    printf 'y\ny\n' | sudo "$VENTOY" -I -g -L DESINFECT "$DEV"
    sudo udevadm settle
    sleep 2
fi

PART="$(lsblk -lnpo NAME,FSTYPE "$DEV" | awk '$2=="exfat"{print $1; exit}')"
[[ -n "$PART" ]] || die "no exFAT data partition found on $DEV (is Ventoy installed? run without --update)"
mountpoint -q "$(findmnt -no TARGET "$PART" 2>/dev/null || echo /nonexistent)" && sudo umount "$PART"

sudo mount -t exfat -o uid="$(id -u)",gid="$(id -g)" "$PART" "$MNT"

# --- Sync: only write what is new or changed ----------------------------------
# .desinfect-sync on the stick remembers the SHA-256 of every file this script
# wrote. logs\ and keys\ and your own ISOs are never touched.
MANIFEST="$MNT/.desinfect-sync"
declare -A HAVE=() WANT=() SRCHASH=()
if [[ -f "$MANIFEST" ]]; then
    while IFS=$'\t' read -r h p; do
        if manifest_rel_ok "$p" && [[ "$h" =~ ^[0-9a-f]{64}$ ]]; then HAVE["$p"]="$h"
        else warn "ignoring a suspicious line in the stick's sync manifest (tampered on the infected machine?)"; fi
    done <"$MANIFEST"
fi
add_dir() {  # $1 source directory, $2 target path on the stick
    local f
    while IFS= read -r -d '' f; do WANT["$2/${f#"$1"/}"]="$f"
    done < <(find "$1" -type f ! -name '*.part' ! -name '*.checked' -print0)
}
add_dir "$W" DESINFECT-WINDOWS
add_dir "$TOOLS" DESINFECT-WINDOWS/tools
for iso in "${ISOS[@]}"; do WANT["iso/$(basename "$iso")"]="$iso"; done
mkdir -p "$STAGE/ventoy"
cat >"$STAGE/ventoy/ventoy.json" <<'JSON'
{
  "control": [
    { "VTOY_LINUX_REMOUNT": "1" },
    { "VTOY_DEFAULT_SEARCH_ROOT": "/iso" }
  ]
}
JSON
# Ventoy: make the data partition mountable again inside the booted Linux
# (the desinfect ISO reads BitLocker keys there), plus the default search folder.
WANT["ventoy/ventoy.json"]="$STAGE/ventoy/ventoy.json"

write_manifest() {
    local p
    for p in "${!HAVE[@]}"; do printf '%s\t%s\n' "${HAVE[$p]}" "$p"; done | sort -k2 >"$MANIFEST.tmp"
    mv "$MANIFEST.tmp" "$MANIFEST"
}
find "$MNT" -name '*.desinfect-part' -delete 2>/dev/null || true   # leftovers of aborted runs

if [[ $FAST -eq 1 ]]; then info "Comparing with the stick (--fast: ISOs only by size, everything else by SHA-256)"
else info "Comparing with the stick (reading every file back and comparing SHA-256; --fast skips the ISOs)"; fi
todo=(); need=0
mapfile -t rels < <(printf '%s\n' "${!WANT[@]}" | sort)
for rel in "${rels[@]}"; do
    src="${WANT[$rel]}"; dst="$MNT/$rel"
    SRCHASH["$rel"]="$(sha256sum "$src" | cut -d' ' -f1)"
    ssz=$(stat -c %s "$src"); dsz=0; [[ -f "$dst" ]] && dsz=$(stat -c %s "$dst")
    why=""
    if [[ ! -f "$dst" ]]; then why="new"
    elif [[ "${HAVE[$rel]:-}" != "${SRCHASH[$rel]}" ]]; then why="changed"
    elif [[ $ssz -ne $dsz ]]; then why="size differs"
    elif [[ ! ( $FAST -eq 1 && "$rel" == iso/* ) && "$(sha256sum "$dst" | cut -d' ' -f1)" != "${SRCHASH[$rel]}" ]]; then why="content changed on the stick"
    fi
    if [[ -n "$why" ]]; then
        todo+=("$rel"); need=$((need + ssz - dsz))
        printf '    \e[33m%-17s\e[0m %s (%s MiB)\n' "$why" "$rel" $((ssz/1024/1024))
    fi
done
# Remove orphaned tools (no longer in the cache); ISOs stay
for rel in "${!HAVE[@]}"; do
    [[ -n "${WANT[$rel]:-}" ]] && continue
    case "$rel" in
        DESINFECT-WINDOWS/*) echo "    removing outdated: $rel"; rm -f "$MNT/$rel"; unset 'HAVE[$rel]' ;;
        *) echo "    keeping (no longer in the source): $rel" ;;
    esac
done
# Files nobody asked for (e.g. dropped there by the infected machine)
while IFS= read -r -d '' f; do
    rel="${f#"$MNT"/}"
    case "$rel" in DESINFECT-WINDOWS/logs/*|DESINFECT-WINDOWS/keys/*) continue ;; esac
    # printf %q: the name comes from the infected machine and may contain terminal escapes
    [[ -n "${WANT[$rel]:-}" ]] || warn "unknown file on the stick: $(printf '%q' "$rel") (not written by this script - check it, it may come from the infected machine)"
done < <(find "$MNT/DESINFECT-WINDOWS" -type f -print0 2>/dev/null)
echo "    $(( ${#rels[@]} - ${#todo[@]} )) unchanged, ${#todo[@]} to write"
free=$(df -B1 --output=avail "$MNT" | tail -1)
(( need < free )) || die "not enough space on the stick: needs $((need/1024/1024)) MiB more, $((free/1024/1024)) MiB free"

# Progress: pv shows a bar and remaining time per file; dd writes with dsync so
# the bar shows the real stick speed (otherwise the RAM cache fills first, the
# bar sits at 100 % and then "sync" hangs for minutes).
PV="$(command -v pv || true)"
[[ -n "$PV" ]] || PV="$(nix build --no-link --print-out-paths nixpkgs#pv)/bin/pv"
total=0; for rel in "${todo[@]}"; do total=$((total + $(stat -c %s "${WANT[$rel]}"))); done
done_b=0; i=0
for rel in "${todo[@]}"; do
    src="${WANT[$rel]}"; dst="$MNT/$rel"; i=$((i + 1))
    ssz=$(stat -c %s "$src")
    info "[$i/${#todo[@]}] $rel  ($((ssz/1024/1024)) MiB, total $(( (done_b + ssz) * 100 / (total > 0 ? total : 1) ))% after this file)"
    mkdir -p "$(dirname "$dst")"
    rm -f "$dst"   # delete first: needs no double space
    unset 'HAVE[$rel]'; write_manifest
    if (( ssz > 8*1024*1024 )); then
        "$PV" -pterab -s "$ssz" -N "$(basename "$rel")" "$src" |
            dd of="$dst.desinfect-part" bs=16M iflag=fullblock oflag=dsync status=none
    else
        cp --no-preserve=mode "$src" "$dst.desinfect-part"
    fi
    mv "$dst.desinfect-part" "$dst"
    done_b=$((done_b + ssz))
    HAVE["$rel"]="${SRCHASH[$rel]}"; write_manifest
done
sync
info "Done. Contents of the stick:"
find "$MNT" -maxdepth 2 -not -path "$MNT" | sed "s|$MNT/||" | sort
if [[ ${#ISOS[@]} -eq 0 ]]; then
    echo "Note: no ISO on the stick. Later: $0 $DEV --update --iso <file.iso>"
fi
