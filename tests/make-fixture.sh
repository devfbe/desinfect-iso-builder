#!/usr/bin/env bash
# Builds an artificial "infected" Windows directory tree for testing
# win-autoruns / desinfect-scan:  tests/make-fixture.sh <target-dir>
# Needs: hivex (hivexsh), sqlite3, iconv. Contains EICAR (harmless AV test file).
set -euo pipefail
T="${1:?target directory}"
rm -rf "$T"; mkdir -p "$T"
HIVEX_SRC="$(nix build --no-link --print-out-paths nixpkgs#hivex.src)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
tar xzf "$HIVEX_SRC" -C "$tmp" --wildcards '*/images/minimal'
MIN="$(echo "$tmp"/*/images/minimal)"

W="$T/Windows/System32"
mkdir -p "$W/config" "$W/Tasks/Microsoft/Windows/Defrag" "$W/winevt/Logs"
U="$T/Users/Max"
mkdir -p "$U/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup" \
         "$U/AppData/Local/ShopHelper" "$T/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp"

hive() {  # $1 Zieldatei, stdin: hivexsh-Befehle
    cp "$MIN" "$1"; chmod u+w "$1"
    hivexsh -w "$1"
}

# SOFTWARE: Run entry (adware), tampered Winlogon, Chrome policy forcing an extension
hive "$W/config/SOFTWARE" <<'EOF'
add Microsoft
cd Microsoft
add Windows
cd Windows
add CurrentVersion
cd CurrentVersion
add Run
cd Run
setval 2
SecurityHealth
string:C:\Windows\system32\SecurityHealthSystray.exe
ShopHelper
string:"C:\Users\Max\AppData\Local\ShopHelper\shophelper.exe" /silent
cd \Microsoft
add Windows NT
cd Windows NT
add CurrentVersion
cd CurrentVersion
add Winlogon
cd Winlogon
setval 2
Shell
string:explorer.exe, C:\ProgramData\svc\host.exe
Userinit
string:C:\Windows\system32\userinit.exe,
cd \
add Policies
cd Policies
add Google
cd Google
add Chrome
cd Chrome
add ExtensionInstallForcelist
cd ExtensionInstallForcelist
setval 1
1
string:abcdefghijklmnopabcdefghijklmnop;https://evil.example/update.xml
commit
EOF

# SYSTEM: Select\Current=1, one legitimate and one suspicious service
hive "$W/config/SYSTEM" <<'EOF'
add Select
cd Select
setval 1
Current
dword:1
cd \
add ControlSet001
cd ControlSet001
add Services
cd Services
add Tcpip
cd Tcpip
setval 2
ImagePath
string:System32\drivers\tcpip.sys
Start
dword:0
cd \ControlSet001\Services
add UpdaterSvc
cd UpdaterSvc
setval 3
ImagePath
string:C:\ProgramData\Updater\updsvc.exe
Start
dword:2
DisplayName
string:Shopping Updater Service
commit
EOF

# NTUSER.DAT: per-user autostart with PowerShell
hive "$U/NTUSER.DAT" <<'EOF'
add Software
cd Software
add Microsoft
cd Microsoft
add Windows
cd Windows
add CurrentVersion
cd CurrentVersion
add Run
cd Run
setval 1
Promo
string:powershell.exe -w hidden -enc SQBFAFgA
commit
EOF

# Scheduled task (UTF-16 like on Windows) + a Microsoft task (ignored)
task() {
    printf '<?xml version="1.0" encoding="UTF-16"?>\n<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><RegistrationInfo><Author>%s</Author></RegistrationInfo><Actions Context="Author"><Exec><Command>%s</Command><Arguments>%s</Arguments></Exec></Actions></Task>\n' "$2" "$3" "$4" |
        iconv -f utf-8 -t utf-16 > "$1"
}
task "$W/Tasks/ShopHelperUpdate" "Max" 'C:\Users\Max\AppData\Local\ShopHelper\update.exe' '/check'
task "$W/Tasks/Microsoft/Windows/Defrag/ScheduledDefrag" "Microsoft" '%windir%\system32\defrag.exe' '-c'

# Startup folders
echo "[InternetShortcut]" > "$U/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/Deals.url"
echo "" > "$T/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/desktop.ini"

# Chrome: push allowed for a spam site, hijacked start page, foreign extension
C="$U/AppData/Local/Google/Chrome/User Data/Default"
mkdir -p "$C/Extensions/abcdefghijklmnopabcdefghijklmnop/1.0_0/_locales/en"
cat > "$C/Preferences" <<'EOF'
{"profile":{"content_settings":{"exceptions":{"notifications":{
  "https://win-prize-now.example:443,*":{"setting":1},
  "https://news.example:443,*":{"setting":2}}}}},
 "homepage":"http://search-deals.example/",
 "session":{"startup_urls":["http://search-deals.example/start"]},
 "default_search_provider_data":{"template_url_data":{"short_name":"DealSearch","url":"http://search-deals.example/?q={searchTerms}"}},
 "extensions":{"settings":{"abcdefghijklmnopabcdefghijklmnop":{"from_webstore":false,"location":3}}}}
EOF
cat > "$C/Extensions/abcdefghijklmnopabcdefghijklmnop/1.0_0/manifest.json" <<'EOF'
{"name":"__MSG_appName__","version":"1.0","default_locale":"en","permissions":["tabs","<all_urls>","notifications"]}
EOF
echo '{"appName":{"message":"Super Coupon Finder"}}' > "$C/Extensions/abcdefghijklmnopabcdefghijklmnop/1.0_0/_locales/en/messages.json"

# Firefox: push allowed
F="$U/AppData/Roaming/Mozilla/Firefox/Profiles/x1y2.default-release"
mkdir -p "$F"
sqlite3 "$F/permissions.sqlite" "create table moz_perms(id integer, origin text, type text, permission integer);
  insert into moz_perms values(1,'https://click-here-reward.example','desktop-notification',1);
  insert into moz_perms values(2,'https://ok.example','desktop-notification',2);"
echo '{"addons":[{"id":"coupon@ext","type":"extension","active":true,"location":"app-profile","defaultLocale":{"name":"Coupon Bar"}}]}' > "$F/extensions.json"

# EICAR as the "adware binary"
echo WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo= |
    base64 -d > "$U/AppData/Local/ShopHelper/shophelper.exe"
echo "Fixture ready: $T"
