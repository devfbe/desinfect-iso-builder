#!/usr/bin/env bash
# Checks that every command named in iso/TOOLS.md and every listed Python module
# is really inside the ISO. Builds only the system profile (not the whole ISO).
# Usage: tests/check-tools.sh
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "== building the system profile (nixosConfigurations.desinfect.config.system.path)"
SP="$(nix build --no-link --print-out-paths "$ROOT#nixosConfigurations.desinfect.config.system.path")"
echo "   $SP"
missing=0; n=0
# shellcheck disable=SC2016  # the backticks below are literal Markdown
while read -r cmd; do
    n=$((n + 1))
    if [[ ! -e "$SP/bin/$cmd" ]]; then echo "MISSING command: $cmd"; missing=$((missing + 1)); fi
done < <(sed -nE 's/^- `([^` ]+)`:.*/\1/p' "$ROOT/iso/TOOLS.md")
mods=(pefile yara oletools dissect.target lief capstone dnfile msoffcrypto plyvel tlsh Crypto vivisect pdfminer unicorn ppdeep)
for m in "${mods[@]}"; do
    n=$((n + 1))
    "$SP/bin/python3" -c "import $m" 2>/dev/null || { echo "MISSING python module: $m"; missing=$((missing + 1)); }
done
# capa is a repackaged PyInstaller binary: make sure it actually starts
n=$((n + 1))
if "$SP/bin/capa" --version >/dev/null 2>&1; then echo "capa starts: $("$SP/bin/capa" --version 2>&1 | head -1)"
else echo "BROKEN: capa does not start"; missing=$((missing + 1)); fi
if [[ $missing -eq 0 ]]; then echo "PASS: all $n tools and modules present"; else echo "FAIL: $missing of $n missing"; exit 1; fi
