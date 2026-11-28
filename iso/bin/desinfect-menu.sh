set +e  # menu: a failing action must never end it
# Interactive menu on tty1. The status at the top refreshes every 15 s.
# All actions write reports to /root/reports (an analyst can read them via SSH).
export DIALOGRC=/etc/desinfect/dialogrc
TITLE="desinfect live"
REP=/root/reports
mkdir -p "$REP"

ok()   { printf '\\Z2%s\\Zn' "$1"; }
bad()  { printf '\\Z1%s\\Zn' "$1"; }
warn() { printf '\\Z3%s\\Zn' "$1"; }

status() {
    local s="" wif ssid ip lan sshc keys bl mounted last
    # Wi-Fi
    wif="$(iw dev 2>/dev/null | awk '/Interface/{print $2; exit}')"
    if [[ -n "$wif" ]]; then
        ssid="$(iw dev "$wif" link 2>/dev/null | awk -F': ' '/SSID/{print $2}')"
        ip="$(ip -4 -o addr show "$wif" 2>/dev/null | awk '{print $4}' | head -1)"
        if [[ -n "$ssid" ]]; then s+="Wi-Fi   $(ok "connected to $ssid") ${ip:-$(warn '(no IP yet)')}\n"
        else s+="Wi-Fi   $(warn "not connected") ($wif)\n"; fi
    else
        s+="Wi-Fi   $(bad "no Wi-Fi card detected")\n"
    fi
    lan="$(ip -4 -o addr show 2>/dev/null | awk '$2 ~ /^(en|eth)/{print $2" "$4}' | head -1)"
    [[ -n "$lan" ]] && s+="LAN     $(ok "$lan")\n"
    # SSH
    if systemctl is-active -q sshd 2>/dev/null; then
        sshc="$(ss -Htn state established '( sport = :22 )' 2>/dev/null | wc -l)"
        if [[ "$sshc" -gt 0 ]]; then s+="SSH     $(ok "active, $sshc connection(s)")\n"
        else s+="SSH     $(ok "active"), nobody connected yet\n"; fi
    else
        s+="SSH     $(warn "off (no SSH key in this ISO)")\n"
    fi
    # Stick / keys
    if mountpoint -q /run/stick; then
        keys="$(grep -hoE '[0-9]{6}(-[0-9]{6}){7}' /run/stick/DESINFECT-WINDOWS/keys/*.txt 2>/dev/null | sort -u | wc -l)"
        if [[ "$keys" -gt 0 ]]; then s+="Stick   $(ok "readable"), BitLocker key(s): $(ok "$keys found")\n"
        else s+="Stick   $(ok "readable"), BitLocker keys: none\n"; fi
    else
        s+="Stick   $(warn "not mounted") (type keys in by hand if needed)\n"
    fi
    # BitLocker / Windows
    bl="$(blkid -t TYPE=BitLocker -o device 2>/dev/null | wc -l)"
    [[ "$bl" -gt 0 ]] && s+="Disk    $(warn "$bl BitLocker partition(s)")\n"
    mounted=""
    for m in /mnt/win/*; do
        mountpoint -q "$m" || continue
        if findmnt -no OPTIONS "$m" | grep -qw rw; then mounted+="$(basename "$m")$(bad '[rw]') "
        else mounted+="$(basename "$m")[ro] "; fi
    done
    if [[ -n "$mounted" ]]; then s+="Windows $(ok "mounted:") $mounted\n"
    else s+="Windows $(warn "not mounted")\n"; fi
    mountpoint -q /mnt/backup && s+="Backup  $(ok "target /mnt/backup") $(df -h --output=avail /mnt/backup | tail -1) free\n"
    # last scan
    last="$(ls -dt "$REP"/scan-* 2>/dev/null | head -1)"
    if [[ -n "$last" ]]; then
        local c y
        c="$(wc -l < "$last/clamav-found.txt" 2>/dev/null || echo 0)"
        y="$(wc -l < "$last/yara-found.txt" 2>/dev/null || echo 0)"
        if [[ -f "$last/clamav-ERROR" ]]; then s+="Scan    $(bad "ClamAV had errors, incomplete") ($(basename "$last"))\n"
        elif [[ $((c + y)) -gt 0 ]]; then s+="Scan    $(bad "ClamAV $c / YARA $y hits") ($(basename "$last"))\n"
        else s+="Scan    $(ok "no hits") ($(basename "$last"))\n"; fi
    fi
    last="$(ls -t "$REP"/autoruns-*.txt 2>/dev/null | head -1)"
    if [[ -n "$last" ]]; then
        s+="Autorun $(sed -n 2p "$last")\n"
    fi
    printf '%b' "$s"
}

pause() { echo; read -rp "-- Press Enter to continue --" _; }

run() {  # title, command...: runs visibly in the terminal
    clear
    echo -e "\e[1;36m== $1\e[0m"; shift
    "$@" || echo -e "\e[33m(command ended with error $?)\e[0m"
    pause
}

show_file() { dialog --title "$1" --exit-label "Back" --textbox "$2" 0 0; }

pick_report() {
    local items=() f
    while read -r f; do items+=("$f" ""); done < <(cd "$REP" && ls -t 2>/dev/null)
    [[ ${#items[@]} -gt 0 ]] || { dialog --msgbox "No reports yet." 6 40; return; }
    f="$(dialog --stdout --title "Reports ($REP)" --menu "Select:" 20 70 12 "${items[@]}")" || return
    if [[ -d "$REP/$f" ]]; then
        local sub=()
        while read -r g; do sub+=("$g" ""); done < <(cd "$REP/$f" && ls)
        g="$(dialog --stdout --menu "$f" 20 70 12 "${sub[@]}")" || return
        show_file "$f/$g" "$REP/$f/$g"
    else
        show_file "$f" "$REP/$f"
    fi
}

mount_windows() {
    clear
    echo -e "\e[1;36m== Mount Windows (read-only)\e[0m"
    if blkid -t TYPE=BitLocker -o device >/dev/null 2>&1; then bitlocker-open || true; fi
    win-mount || true
    pause
}

backup_menu() {
    local items=() n size fs label
    while read -r n size fs label; do items+=("$n" "$size $fs $label"); done < <(win-backup targets)
    if [[ ${#items[@]} -eq 0 ]]; then
        dialog --msgbox "No suitable target partition found.\n\nConnect an external USB disk (NTFS, exFAT or ext4) and try again." 9 60
        return
    fi
    local tgt mode
    tgt="$(dialog --stdout --title "Backup: target" --menu "Back up to? (the stick and the Windows disk are hidden)" 16 70 8 "${items[@]}")" || return
    mode="$(dialog --stdout --title "Backup: type" --menu "What to back up?" 12 70 3 \
        users "User data (Users\\*, without caches) - fast" \
        image "Full disk image (ddrescue) - slow, everything")" || return
    win-backup mount "$tgt" >/dev/null || { dialog --msgbox "Could not mount $tgt writable." 6 50; return; }
    if [[ "$mode" == users ]]; then
        dialog --yesno "Back up user data of all mounted Windows partitions to\n$tgt (/mnt/backup)?" 8 64 || return
        run "Backup user data" win-backup users /mnt/backup
    else
        local disks=() d
        while read -r d sz model; do disks+=("$d" "$sz $model"); done < <(lsblk -dpno NAME,SIZE,MODEL | grep -vE 'loop|sr|zram')
        d="$(dialog --stdout --title "Source disk" --menu "Which disk to image?" 14 70 6 "${disks[@]}")" || return
        dialog --yesno "Image $d to $tgt (/mnt/backup)?\nThis takes a long time." 8 60 || return
        run "Disk image" win-backup image "$d" /mnt/backup
    fi
}

net_menu() {
    local c
    c="$(dialog --stdout --title "Network" --menu "" 12 60 4 \
        info "Show details" \
        wlan "Reconnect Wi-Fi" \
        dhcp "Renew DHCP")" || return
    case "$c" in
        info) run "Network" bash -c 'ip -br addr; echo; for i in $(iw dev | awk "/Interface/{print \$2}"); do iw dev $i link; done; echo; ip route' ;;
        wlan) run "Reconnect Wi-Fi" bash -c 'systemctl restart "wpa_supplicant*" && sleep 8 && iw dev | awk "/Interface/{print \$2}" | xargs -r -I{} iw dev {} link' ;;
        dhcp) run "DHCP" systemctl restart dhcpcd ;;
    esac
}

while true; do
    choice="$(dialog --stdout --colors --cr-wrap --no-collapse --no-cancel --timeout 15 --title "$TITLE" \
        --menu "$(status)\n" 0 0 0 \
        1 "System info (hardware, Secure Boot, TPM, SMART, battery)" \
        2 "Disk overview (BitLocker, NTFS, hibernation)" \
        3 "Mount Windows (unlock BitLocker, read-only)" \
        4 "Check autostarts & browsers (popups, extensions)" \
        5 "Quick virus scan (typical malware locations)" \
        6 "Full virus scan (whole partition, takes long)" \
        7 "Back up (user data or disk image)" \
        8 "View reports" \
        9 "Network" \
        t "Tool index (all analysis tools)" \
        s "Shell (back to the menu with 'exit')" \
        r "Reboot" \
        p "Power off")"
    rc=$?
    [[ $rc -ne 0 ]] && continue   # timeout/ESC: redraw status
    case "$choice" in
        1) run "System info" sysinfo ;;
        2) run "Disk overview" win-disks ;;
        3) mount_windows ;;
        4) run "Autostarts & browsers" win-autoruns
           f="$(ls -t "$REP"/autoruns-*.txt 2>/dev/null | head -1)"
           [[ -n "$f" ]] && show_file "Autostarts & browsers (scroll with arrow keys)" "$f" ;;
        5) run "Quick virus scan" desinfect-scan ;;
        6) dialog --yesno "Full scan of all mounted partitions.\nThis can take hours. Start?" 8 60 && run "Full virus scan" desinfect-scan --full ;;
        7) backup_menu ;;
        8) pick_report ;;
        9) net_menu ;;
        t) show_file "Tool index (/etc/desinfect/TOOLS.md)" /etc/desinfect/TOOLS.md ;;
        s) clear; echo "Shell. Type 'exit' to return to the menu."; bash -l || true ;;
        r) dialog --yesno "Reboot?" 6 30 && systemctl reboot ;;
        p) dialog --yesno "Power off?" 6 30 && systemctl poweroff ;;
    esac
done
