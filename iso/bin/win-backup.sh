# Backup before any cleanup.
#   win-backup users  <TARGET_DIR>           user data (Users\*) of all /mnt/win/* via rsync
#   win-backup image  <SOURCE_DISK> <TARGET_DIR>   full disk image via ddrescue
#   win-backup targets                       list possible target partitions
#   win-backup mount  <PARTITION>            mount a target partition writable at /mnt/backup
set -o pipefail
cmd="${1:-}"; shift || true

stick_disk() {
    # physical disk below the stick partition (also through Ventoy's device-mapper)
    local p; p="$(blkid -L DESINFECT 2>/dev/null || true)"
    [[ -n "$p" ]] && lsblk -lnso NAME,TYPE "$p" | awk '$2=="disk"{d=$1} END{print d}'
}
win_disks() {
    for m in /mnt/win/*; do
        mountpoint -q "$m" || continue
        local src; src="$(findmnt -no SOURCE "$m")"
        # dislocker file -> find the real device
        if [[ "$src" == *dislocker-file* || "$src" == /dev/loop* ]]; then
            src="/dev/$(basename "$m")"
        fi
        local pk; pk="$(lsblk -no PKNAME "$src" 2>/dev/null | head -1)"
        pk="${pk:-$src}"; echo "${pk#/dev/}"   # whole disk without partitions: itself
    done | sort -u
}

real_target() {  # never back up into RAM or the live system
    local fs; fs="$(findmnt -no FSTYPE -T "$1" 2>/dev/null)"
    case "$fs" in
        tmpfs|overlay|squashfs|iso9660|"") echo "ERROR: $1 is on '$fs' (RAM / live system), not on a real disk."; exit 1 ;;
    esac
}

case "$cmd" in
targets)
    skip=" $(stick_disk) $(win_disks) "
    echo "Hidden as targets (stick and Windows disks): ${skip// / }" >&2
    lsblk -Pnpo NAME,SIZE,FSTYPE,LABEL,TYPE,PKNAME | while read -r line; do
        declare -A f=()
        while [[ "$line" =~ ^\ *([A-Z]+)=\"([^\"]*)\"(.*)$ ]]; do
            f[${BASH_REMATCH[1]}]="${BASH_REMATCH[2]}"; line="${BASH_REMATCH[3]}"
        done
        case "${f[TYPE]}" in part|disk) ;; *) continue ;; esac
        [[ "${f[NAME]}" == /dev/loop* || "${f[NAME]}" == /dev/sr* || "${f[NAME]}" == /dev/zram* ]] && continue
        disk="${f[PKNAME]:-${f[NAME]}}"; disk="${disk#/dev/}"
        [[ "$skip" == *" $disk "* ]] && continue
        case "${f[FSTYPE]}" in
            ntfs|exfat|ext4|vfat|xfs|btrfs) echo "${f[NAME]} ${f[SIZE]} ${f[FSTYPE]} ${f[LABEL]:--}" ;;
        esac
    done ;;
mount)
    part="${1:?partition}"
    mkdir -p /mnt/backup
    mountpoint -q /mnt/backup && umount /mnt/backup
    case "$(blkid -s TYPE -o value "$part")" in
        ntfs) ntfs-3g -o rw "$part" /mnt/backup ;;
        *)    mount "$part" /mnt/backup ;;
    esac || { echo "ERROR: could not mount $part."; exit 1; }
    df -h /mnt/backup | tail -1 ;;
users)
    real_target "${1:?target directory}"
    dst="$1/desinfect-backup-$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$dst"
    for m in /mnt/win/*; do
        [[ -d "$m/Users" ]] || continue
        echo "== $m/Users -> $dst/$(basename "$m")"
        mkdir -p "$dst/$(basename "$m")"
        rsync -rlt --info=progress2 --no-inc-recursive \
            --exclude='AppData/Local/Temp/' --exclude='AppData/Local/*/Cache/' \
            --exclude='AppData/Local/*/*/Cache/' --exclude='AppData/Local/*/*/*/Cache/' \
            --exclude='AppData/Local/Packages/*/AC/' --exclude='NTUSER.DAT.LOG*' \
            "$m/Users/" "$dst/$(basename "$m")/Users/"
    done
    cp -r /root/reports "$dst/reports" 2>/dev/null || true
    echo "Done: $dst"; du -sh "$dst" ;;
image)
    src="${1:?source disk}"; dir="${2:?target directory}"
    real_target "$dir"
    name="$(basename "$src")-$(date +%Y%m%d-%H%M%S)"
    need=$(blockdev --getsize64 "$src"); free=$(df -B1 --output=avail "$dir" | tail -1)
    if (( need > free )); then
        echo "Not enough space: needs $((need/1024/1024/1024)) GiB, free $((free/1024/1024/1024)) GiB"; exit 1
    fi
    echo "Image $src ($((need/1024/1024/1024)) GiB) -> $dir/$name.img"
    ddrescue -n "$src" "$dir/$name.img" "$dir/$name.map" && ddrescue -r2 "$src" "$dir/$name.img" "$dir/$name.map"
    sha256sum "$dir/$name.img" | tee "$dir/$name.img.sha256" ;;
*)
    sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
