# Unlocks BitLocker partitions with dislocker and mounts them to /mnt/win/<name>.
#   bitlocker-open [--rw] [/dev/X ...]
# Order: clear key (BitLocker suspended / waiting for activation)
#        -> recovery keys from /run/stick/DESINFECT-WINDOWS/keys/*.txt
#        -> typed in by hand
rw=0; devs=()
for a in "$@"; do
    case "$a" in
        --rw) rw=1 ;;
        /dev/*) devs+=("$a") ;;
        *) echo "Usage: bitlocker-open [--rw] [/dev/X ...]"; exit 1 ;;
    esac
done
if [[ ${#devs[@]} -eq 0 ]]; then
    mapfile -t devs < <(blkid -t TYPE=BitLocker -o device || true)
    echo "Found BitLocker partitions: ${devs[*]:-none}"
fi
[[ ${#devs[@]} -gt 0 ]] || { echo "No BitLocker partitions found."; exit 1; }

mountpoint -q /run/stick || stick-mount || true
keys=()
shopt -s nullglob
keyfiles=(/run/stick/DESINFECT-WINDOWS/keys/*.txt)
shopt -u nullglob
if [[ ${#keyfiles[@]} -gt 0 ]]; then
    mapfile -t keys < <(grep -hoE '[0-9]{6}(-[0-9]{6}){7}' "${keyfiles[@]}" | sort -u)
    echo "Read ${#keys[@]} recovery key(s) from ${#keyfiles[@]} file(s) on the stick."
else
    echo "No key files in /run/stick/DESINFECT-WINDOWS/keys (run BITLOCKER-KEY.cmd on Windows first, or type the key in)."
fi

ro_flag=(-r); [[ $rw -eq 1 ]] && ro_flag=()

for dev in "${devs[@]}"; do
    name="$(basename "$dev")"
    dl="/run/dislocker/$name"
    target="/mnt/win/$name"
    mkdir -p "$dl" "$target"
    if mountpoint -q "$target"; then echo "$target is already mounted"; continue; fi

    ok=0
    if dislocker "${ro_flag[@]}" -V "$dev" -c -- "$dl" 2>/dev/null; then
        echo "$dev: opened with the clear key (BitLocker was suspended)."; ok=1
    else
        for k in "${keys[@]}"; do
            if dislocker "${ro_flag[@]}" -V "$dev" -p"$k" -- "$dl" 2>/dev/null; then
                echo "$dev: opened with a recovery key from the stick."; ok=1; break
            fi
        done
    fi
    if [[ $ok -eq 0 ]]; then
        read -rp "Recovery key for $dev (48 digits, empty = skip): " k
        [[ -n "$k" ]] || continue
        if dislocker "${ro_flag[@]}" -V "$dev" -p"$k" -- "$dl"; then ok=1; else echo "$dev: key does not match."; continue; fi
    fi

    if [[ $rw -eq 1 ]]; then
        ntfs-3g -o rw "$dl/dislocker-file" "$target" && echo "$dev -> $target  (WRITABLE)"
    else
        mount -t ntfs3 -o ro,loop "$dl/dislocker-file" "$target" 2>/dev/null ||
            ntfs-3g -o ro "$dl/dislocker-file" "$target"
        echo "$dev -> $target  (read-only; writable only with --rw)"
    fi
done
