# Mounts the Ventoy data partition (label DESINFECT) read-only at /run/stick.
# Note: Ventoy maps the stick through device-mapper (/dev/mapper/sdX1); the raw
# partition stays busy. Mounting works because prepare-stick.sh sets
# VTOY_LINUX_REMOUNT=1 in ventoy.json.
# Security: a label alone can be faked (e.g. a partition named DESINFECT on the
# Windows disk that feeds us wrong BitLocker keys). So we only accept exactly
# ONE exFAT partition with this label whose physical disk is attached via USB.
target=/run/stick
if mountpoint -q "$target"; then echo "$target is already mounted ($(findmnt -no SOURCE "$target"))."; exit 0; fi

# Physical disk below a device, walking through device-mapper and partitions.
phys_disk() { lsblk -lnpso NAME,TYPE "$1" 2>/dev/null | awk '$2=="disk"{d=$1} END{print d}'; }
# All devices below a device (itself excluded), e.g. /dev/mapper/sda1 -> /dev/sda1 /dev/sda
below() { lsblk -lnpso NAME "$1" 2>/dev/null | tail -n +2; }

mapfile -t cands < <(blkid -t LABEL=DESINFECT -o device 2>/dev/null || true)
echo "Devices with label DESINFECT: ${cands[*]:-none}"
ok=()
for d in "${cands[@]}"; do
    fs="$(blkid -s TYPE -o value "$d")"
    [[ "$fs" == exfat ]] || { echo "  skip $d: file system '$fs', expected exfat"; continue; }
    disk="$(phys_disk "$d")"
    tran="$(lsblk -dno TRAN "${disk:-/nonexistent}" 2>/dev/null | tr -d ' ')"
    if [[ "$tran" != usb ]]; then
        echo "  skip $d: physical disk ${disk:-unknown} is attached via '${tran:-unknown}', not usb"; continue
    fi
    echo "  candidate $d (physical disk $disk, usb)"
    ok+=("$d")
done
# Ventoy: /dev/mapper/sda1 and /dev/sda1 are the same data. Keep the top device.
if [[ ${#ok[@]} -gt 1 ]]; then
    lower=" "
    for d in "${ok[@]}"; do lower+="$(below "$d" | tr '\n' ' ')"; done
    top=()
    for d in "${ok[@]}"; do
        if [[ "$lower" == *" $d "* ]]; then echo "  $d lies below another candidate, using the upper device"
        else top+=("$d"); fi
    done
    ok=("${top[@]}")
fi
if [[ ${#ok[@]} -eq 0 ]]; then echo "No DESINFECT stick (exFAT on USB) found. Type BitLocker keys in by hand if needed."; exit 1; fi
if [[ ${#ok[@]} -gt 1 ]]; then echo "Several DESINFECT partitions (${ok[*]}) - ambiguous, mounting none. Unplug the other stick or mount by hand: mount -o ro <dev> $target"; exit 1; fi
dev="${ok[0]}"
mkdir -p "$target"
if mount -o ro,nosuid,nodev,noexec "$dev" "$target"; then
    echo "Stick ($dev) mounted read-only at $target."
else
    echo "Could not mount $dev (busy? Ventoy without VTOY_LINUX_REMOUNT?). Type BitLocker keys in by hand if needed."
    exit 1
fi
