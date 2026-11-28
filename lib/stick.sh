# shellcheck shell=bash
# Helpers for prepare-stick.sh. The stick has been plugged into the infected
# machine, so everything read back from it (the sync manifest, file contents)
# is untrusted.

# True if a path from the manifest is one this script could have written:
# relative, inside iso/, ventoy/ or DESINFECT-WINDOWS/, no "..", no control
# characters. Anything else is ignored (never deleted, never trusted).
manifest_rel_ok() {
    local rel="$1"
    [[ -n "$rel" ]] || return 1
    [[ "$rel" != /* ]] || return 1
    [[ "$rel" =~ ^(iso|ventoy|DESINFECT-WINDOWS)/ ]] || return 1
    [[ "$rel" != *[[:cntrl:]]* ]] || return 1
    local part
    IFS='/' read -ra parts <<<"$rel"
    for part in "${parts[@]}"; do
        [[ "$part" != ".." && "$part" != "." && -n "$part" ]] || return 1
    done
    return 0
}
