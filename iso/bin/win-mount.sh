# Mounts NTFS partitions to /mnt/win/<name>. Read-only by default.
#   win-mount [--rw] [/dev/X ...]     without a device: all unencrypted NTFS partitions
rw=0; devs=()
for a in "$@"; do
    case "$a" in
        --rw) rw=1 ;;
        /dev/*) devs+=("$a") ;;
        *) echo "Usage: win-mount [--rw] [/dev/X ...]"; exit 1 ;;
    esac
done
if [[ ${#devs[@]} -eq 0 ]]; then
    mapfile -t devs < <(lsblk -lnpo NAME,FSTYPE | awk '$2=="ntfs"{print $1}' | grep -v '^/dev/mapper' || true)
    echo "Found NTFS partitions: ${devs[*]:-none}"
fi
[[ ${#devs[@]} -gt 0 ]] || { echo "No NTFS partitions found (BitLocker? -> bitlocker-open)"; exit 1; }

for dev in "${devs[@]}"; do
    name="$(basename "$dev")"
    target="/mnt/win/$name"
    mkdir -p "$target"
    if mountpoint -q "$target"; then echo "$target is already mounted"; continue; fi
    if [[ $rw -eq 1 ]]; then
        # ntfs-3g refuses rw on hibernated / Fast Startup volumes - on purpose.
        ntfs-3g -o rw "$dev" "$target" && echo "$dev -> $target  (WRITABLE)"
    else
        mount -t ntfs3 -o ro "$dev" "$target" 2>/dev/null || ntfs-3g -o ro "$dev" "$target"
        echo "$dev -> $target  (read-only; writable only with --rw)"
    fi
done
