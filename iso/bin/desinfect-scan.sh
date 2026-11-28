# Scans mounted Windows partitions with ClamAV, YARA (signature-base) and
# Chainsaw (Sigma rules on Windows event logs). Results in /root/reports/scan-<time>/.
#   desinfect-scan [--full] [TARGET ...]
#   default: quick scan of the typical malware locations under every /mnt/win/*
#   --full:  whole partition(s). ClamAV then runs as clamd with one thread per
#            CPU (the signature database is loaded once, not once per folder).
full=0; targets=()
for a in "$@"; do
    case "$a" in
        --full) full=1 ;;
        -*) echo "Usage: desinfect-scan [--full] [TARGET ...]"; exit 1 ;;
        *) targets+=("$a") ;;
    esac
done
if [[ ${#targets[@]} -eq 0 ]]; then
    for m in /mnt/win/*; do mountpoint -q "$m" && targets+=("$m"); done
    echo "Mounted partitions found: ${targets[*]:-none}"
fi
[[ ${#targets[@]} -gt 0 ]] || { echo "Nothing mounted - run win-mount or bitlocker-open first."; exit 1; }

out="/root/reports/scan-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$out"
DB=/etc/desinfect/clamav-db
RULES=/etc/desinfect/rules
YARC=/etc/desinfect/yara/signature-base.yarc

# Quick scan paths relative to the Windows root
quick=(Users ProgramData "Program Files" "Program Files (x86)" Windows/Temp Windows/Tasks
       Windows/System32/Tasks Windows/System32/drivers "Windows/SysWOW64")
paths=()
for t in "${targets[@]}"; do
    if [[ $full -eq 1 || ! -d "$t/Windows" ]]; then
        paths+=("$t")
    else
        for q in "${quick[@]}"; do [[ -e "$t/$q" ]] && paths+=("$t/$q"); done
    fi
done
printf '%s\n' "${paths[@]}" > "$out/targets.txt"
echo "Mode: $([[ $full -eq 1 ]] && echo "full (whole partitions)" || echo "quick (typical malware locations; whole partitions with --full)")"
echo "Targets:"; sed 's/^/  /' "$out/targets.txt"
echo "Report: $out"
echo "Limits: files > 300 MB are skipped by ClamAV, > 100 MB by YARA; pagefile/hiberfil/swapfile are never scanned."

# --- ClamAV --------------------------------------------------------------
clamd_pid=""; clam_rc=0   # ClamAV: 0 = clean, 1 = hits, 2 = errors
stop_clamd() { [[ -n "$clamd_pid" ]] && kill "$clamd_pid" 2>/dev/null; true; }
trap stop_clamd EXIT
if [[ -d "$DB" ]]; then
    echo; echo "== ClamAV (database: $(ls "$DB" | tr '\n' ' '))"
    if [[ $full -eq 1 ]]; then
        sock=/run/clamd-desinfect.sock
        conf="$out/clamd.conf"
        cat >"$conf" <<CONF
DatabaseDirectory $DB
LocalSocket $sock
Foreground yes
MaxThreads $(nproc)
MaxFileSize 300M
MaxScanSize 600M
DetectPUA yes
ExcludePath (pagefile|hiberfil|swapfile)\.sys$
LogFile $out/clamd.log
CONF
        rm -f "$sock"   # a leftover socket from a killed clamd would look "ready"
        echo "Starting clamd with $(nproc) threads (loading the database takes about a minute)"
        clamd --config-file="$conf" &
        clamd_pid=$!
        ready=0
        for _ in $(seq 1 300); do
            kill -0 "$clamd_pid" 2>/dev/null || { echo "clamd exited while starting (out of memory?), see $out/clamd.log"; echo "clamd did not start" > "$out/clamav-ERROR"; exit 1; }
            if clamdscan --config-file="$conf" --ping 1 >/dev/null 2>&1; then ready=1; break; fi
            sleep 1
        done
        [[ $ready -eq 1 ]] || { echo "clamd did not answer within 5 minutes, see $out/clamd.log"; echo "clamd timeout" > "$out/clamav-ERROR"; exit 1; }
        echo "clamd is ready, scanning"
        clamdscan --config-file="$conf" --multiscan --fdpass --infected \
            --log="$out/clamav.log" "${paths[@]}" || clam_rc=$?
        stop_clamd; clamd_pid=""
    else
        clamscan --database="$DB" -r -i --max-filesize=300M --max-scansize=600M \
            --detect-pua=yes --exclude='(pagefile|hiberfil|swapfile)\.sys$' \
            --log="$out/clamav.log" "${paths[@]}" || clam_rc=$?
    fi
    grep -E 'FOUND$' "$out/clamav.log" > "$out/clamav-found.txt" || true
    if [[ $clam_rc -ge 2 ]]; then
        echo "ClamAV ended with errors (rc=$clam_rc) - the result is INCOMPLETE, see $out/clamav.log"
        echo "rc=$clam_rc" > "$out/clamav-ERROR"
    fi
else
    echo "No ClamAV database in this ISO (generic build) - skipping ClamAV."
fi

# --- YARA ----------------------------------------------------------------
if [[ -f "$YARC" ]]; then
    echo; echo "== YARA signature-base ($(cat /etc/desinfect/yara/count.txt) rule files, one call per target)"
    for p in "${paths[@]}"; do
        echo "  scanning $p" >&2
        yara -C -r -w -f -p "$(nproc)" --skip-larger=104857600 "$YARC" "$p" 2>>"$out/yara-errors.log" || true
    done | tee "$out/yara-found.txt"
else
    echo "No YARA rules in this ISO (generic build) - skipping YARA."
fi

# --- Chainsaw / Sigma on event logs ---------------------------------------
if [[ -d "$RULES/sigma" ]]; then
    for t in "${targets[@]}"; do
        logs="$t/Windows/System32/winevt/Logs"
        [[ -d "$logs" ]] || { echo "No event logs under $t, skipping Chainsaw there."; continue; }
        echo; echo "== Chainsaw: $logs"
        chainsaw hunt "$logs" -s "$RULES/sigma/rules" \
            --mapping "$RULES/chainsaw/mappings/sigma-event-logs-all.yml" \
            -r "$RULES/chainsaw/rules" --skip-errors \
            --csv --output "$out/chainsaw-$(basename "$t")" -q || true
    done
else
    echo "No Sigma rules in this ISO (generic build) - skipping Chainsaw."
fi

echo
echo "== Summary ($out)"
echo "ClamAV hits: $(wc -l < "$out/clamav-found.txt" 2>/dev/null || echo 0)$([[ -f "$out/clamav-ERROR" ]] && echo "  (ClamAV had ERRORS, result incomplete)")"
echo "YARA hits:   $(wc -l < "$out/yara-found.txt" 2>/dev/null || echo 0)"
echo "Note: PUA.* and Packer heuristics often hit signed vendor files. Check the signer (osslsigncode verify -in FILE) before deleting anything."
ls "$out"
