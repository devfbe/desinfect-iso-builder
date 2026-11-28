#!/usr/bin/env bash
# Offline tests that need no root and no hardware:
#   - win-autoruns on an artificial infected Windows tree (tests/make-fixture.sh)
# Usage: tests/run-tests.sh
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
fail=0

echo "== building fixture"
nix shell nixpkgs#hivex nixpkgs#sqlite nixpkgs#libiconv -c "$ROOT/tests/make-fixture.sh" "$tmp/win" >"$tmp/fixture.log" 2>&1 ||
    { cat "$tmp/fixture.log"; exit 1; }

echo "== win-autoruns on the fixture"
mkdir -p "$tmp/rep"
REPORT_DIR="$tmp/rep" nix shell --impure --expr \
    'with import <nixpkgs> {}; python3.withPackages (p: [ p.dissect-regf p.defusedxml ])' \
    -c python3 "$ROOT/iso/bin/win-autoruns.py" "$tmp/win" >"$tmp/autoruns.out" 2>&1 ||
    { cat "$tmp/autoruns.out"; exit 1; }

python3 - "$tmp/rep" <<'PY' || fail=1
import glob, json, sys
d = json.load(open(glob.glob(sys.argv[1] + "/autoruns-*.json")[0]))
flagged = {i["name"] for i in d["entries"] if i["suspicious"]}
clean = {i["name"] for i in d["entries"] if not i["suspicious"]}
want_flagged = {
    "ShopHelper", "Shell", r"Policies\Google\Chrome\ExtensionInstallForcelist\1", "UpdaterSvc",
    "ShopHelperUpdate", "Promo", "Deals.url", "https://win-prize-now.example:443,*", "homepage",
    "startup_url", "DealSearch", "Super Coupon Finder", "https://click-here-reward.example",
}
want_clean = {"SecurityHealth", "Userinit", "Coupon Bar"}
names = flagged | clean
ok = True
for n in sorted(want_flagged - flagged):
    print(f"FAIL: expected flagged: {n}"); ok = False
for n in sorted(want_clean - clean):
    print(f"FAIL: expected listed and not flagged: {n}"); ok = False
for n in ("Tcpip", "ScheduledDefrag", "https://news.example:443,*"):
    if n in names:
        print(f"FAIL: should not be listed: {n}"); ok = False
cats = {i["category"] for i in d["entries"]}
german = [c for c in cats if any(ch in c for ch in "äöüÄÖÜß")]
if german:
    print(f"FAIL: non-English categories: {german}"); ok = False
print("PASS: win-autoruns fixture" if ok else "win-autoruns fixture: FAILED")
sys.exit(0 if ok else 1)
PY

exit $fail
