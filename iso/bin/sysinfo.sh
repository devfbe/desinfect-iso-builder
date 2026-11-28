# System information of the patient (hardware, firmware, disk health).
# Output on stdout and to /root/reports/sysinfo-<time>.txt
set +e +o pipefail  # info script: missing data must never abort it
out="/root/reports/sysinfo-$(date +%Y%m%d-%H%M%S).txt"
mkdir -p /root/reports
{
echo "== Device"
for k in system-manufacturer system-product-name system-version bios-vendor bios-version bios-release-date; do
    printf '  %-22s %s\n' "$k" "$(dmidecode -s "$k" 2>/dev/null | head -1)"
done
printf '  %-22s %s\n' "system-serial-number" "$(dmidecode -s system-serial-number 2>/dev/null | head -1)  [SENSITIVE]"
echo
echo "== Firmware"
if [[ -d /sys/firmware/efi ]]; then
    sb="unknown"
    f="$(ls /sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null | head -1 || true)"
    if [[ -n "$f" ]]; then
        [[ "$(od -An -t u1 -j4 -N1 "$f" | tr -d ' ')" == 1 ]] && sb="ON" || sb="off"
    fi
    echo "  Boot mode: UEFI, Secure Boot: $sb"
else
    echo "  Boot mode: BIOS/legacy"
fi
if [[ -e /sys/class/tpm/tpm0 ]]; then
    echo "  TPM: present ($(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null || echo ?).x)"
else
    echo "  TPM: not found"
fi
echo
echo "== CPU / RAM"
echo "  $(awk -F': ' '/^model name/{print $2; exit}' /proc/cpuinfo)  ($(nproc) threads)"
echo "  RAM: $(free -h | awk '/^Mem/{print $2}')"
echo
echo "== Disks"
lsblk -dno NAME,SIZE,MODEL,TRAN | grep -vE '^(loop|sr|zram)' | while read -r n rest; do
    health="$(smartctl -H "/dev/$n" 2>/dev/null | grep -Ei 'result|status' | head -1 | sed 's/.*: *//')"
    echo "  /dev/$n  $rest  SMART: ${health:-n/a}"
done
echo
echo "== Network hardware"
lspci 2>/dev/null | grep -Ei 'network|ethernet|wireless' | sed 's/^/  /'
echo
echo "== Battery"
for b in /sys/class/power_supply/BAT*; do
    [[ -d "$b" ]] || continue
    full="$(cat "$b/energy_full" 2>/dev/null || cat "$b/charge_full" 2>/dev/null || echo 0)"
    design="$(cat "$b/energy_full_design" 2>/dev/null || cat "$b/charge_full_design" 2>/dev/null || echo 0)"
    if [[ "$design" -gt 0 ]]; then
        echo "  $(basename "$b"): $(cat "$b/capacity")% charged, health $((full * 100 / design))% of design capacity"
    fi
done
} | tee "$out"
echo
echo "Saved: $out"
