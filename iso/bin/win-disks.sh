# Overview of all disks: file systems, BitLocker, hibernation / Fast Startup.
echo "== Disks and partitions"
lsblk -o NAME,SIZE,TYPE,FSTYPE,LABEL,MODEL,TRAN,MOUNTPOINTS
echo
echo "== Assessment"
while read -r dev fstype; do
    case "$fstype" in
        BitLocker)
            echo "$dev  BitLocker encrypted  -> bitlocker-open $dev" ;;
        ntfs)
            label="$(blkid -s LABEL -o value "$dev" 2>/dev/null || true)"
            state="clean"
            if ! ntfsfix --no-action "$dev" >/dev/null 2>&1; then state="check (ntfsfix reports problems)"; fi
            tmp="$(mktemp -d)"
            if mount -t ntfs3 -o ro "$dev" "$tmp" 2>/dev/null; then
                if [[ -f "$tmp/hiberfil.sys" ]] && [[ -s "$tmp/hiberfil.sys" ]]; then
                    hib="hiberfil.sys present"
                else
                    hib="no hiberfil.sys"
                fi
                win=""; [[ -d "$tmp/Windows/System32" ]] && win=" WINDOWS-SYSTEM"
                umount "$tmp"
            else
                hib="not readable"; win=""
            fi
            rmdir "$tmp"
            echo "$dev  NTFS '$label'$win  ($state, $hib)  -> win-mount $dev" ;;
    esac
done < <(lsblk -lnpo NAME,FSTYPE | awk 'NF==2')
echo
echo "Note: if Windows is hibernated or uses Fast Startup, ntfs-3g refuses to write."
echo "      Reading (the default) always works. To write, shut Windows down fully first"
echo "      (hold Shift while clicking Shut down)."
