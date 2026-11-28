#Requires -RunAsAdministrator
<#
  Enables temporary SSH access for remote analysis.

  - installs OpenSSH Server (from the stick, offline; fallback: Windows feature)
  - creates the local admin "__WIN_USER__" (key login only, random password)
  - allows port 22 only from __AP_NET__
  - connects to the Wi-Fi "__WIFI_SSID__"

  Undo: DISABLE-SSH.cmd
  The placeholders are filled in by prepare-stick.sh.
#>
$ErrorActionPreference = 'Stop'

$WifiSsid  = '__WIFI_SSID__'
$WifiPsk   = '__WIFI_PSK__'
$ApAddr    = '__AP_ADDR__'
$ApNet     = '__AP_NET__'
$PubKey    = '__SSH_PUBKEY__'
$WinUser   = '__WIN_USER__'
$ZipSha256 = '__OPENSSH_SHA256__'

$StickDir  = $PSScriptRoot
$StateDir  = Join-Path $env:ProgramData 'desinfect'
$StateFile = Join-Path $StateDir 'state.json'
$SshData   = Join-Path $env:ProgramData 'ssh'
$ZipPath   = Join-Path $StickDir 'OpenSSH-Win64.zip'
$InstDir   = Join-Path $env:ProgramFiles 'OpenSSH-desinfect'
$FwRule    = 'Desinfect-SSH-In'
$SidAdmins = 'S-1-5-32-544'
$SidSystem = 'S-1-5-18'

$LogDir = Join-Path $StickDir 'logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
Start-Transcript -Path (Join-Path $LogDir ("enable-{0}-{1:yyyyMMdd-HHmmss}.log" -f $env:COMPUTERNAME, (Get-Date))) | Out-Null

# Only trust the state folder if it is owned by Administrators/SYSTEM and only
# accessible to them. Otherwise malware (running as a normal user) could create
# the folder under ProgramData beforehand, with a manipulated state.json.
function Test-AdminOnly($path) {
    # A junction/symlink would make us check (and later icacls /T) its TARGET,
    # e.g. a system folder. Never accept one.
    if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    $acl = Get-Acl $path
    $sidT = [System.Security.Principal.SecurityIdentifier]
    if ($acl.GetOwner($sidT).Value -notin @($SidAdmins, $SidSystem)) { return $false }
    if (-not $acl.AreAccessRulesProtected) { return $false }
    foreach ($r in $acl.GetAccessRules($true, $true, $sidT)) {
        if ($r.IdentityReference.Value -notin @($SidAdmins, $SidSystem)) { return $false }
    }
    return $true
}
if ((Test-Path $StateDir) -and -not (Test-AdminOnly $StateDir)) {
    # Do not delete recursively: the folder is not ours and may contain junctions
    # that would make an admin delete files elsewhere. Rename it out of the way.
    $aside = "desinfect.untrusted-{0:yyyyMMdd-HHmmss}" -f (Get-Date)
    Rename-Item -LiteralPath $StateDir -NewName $aside
    Write-Host "WARNING: $StateDir had a foreign owner or permissions. Moved it to $env:ProgramData\$aside (check it by hand) and starting fresh." -ForegroundColor Yellow
}
New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
if ((Get-Item -LiteralPath $StateDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw "$StateDir was replaced by a junction/symlink right after creating it - something on this machine interferes. Not continuing."
}
& icacls.exe $StateDir /setowner "*$SidAdmins" /T /Q | Out-Null
& icacls.exe $StateDir /inheritance:r /grant:r "*${SidAdmins}:(OI)(CI)F" /grant:r "*${SidSystem}:(OI)(CI)F" /T /Q | Out-Null
if (-not (Test-AdminOnly $StateDir)) { throw "Could not secure $StateDir." }
function Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
# Trusted only if: no reparse point (junction/symlink), owner is Administrators,
# SYSTEM or TrustedInstaller, and nobody else has any write/delete/ACL right.
# Read access for others (e.g. Authenticated Users) is fine.
function Test-NoForeignWrite($path) {
    $item = Get-Item -LiteralPath $path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    $acl = Get-Acl -LiteralPath $path
    $sidT = [System.Security.Principal.SecurityIdentifier]
    $trusted = @('S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    if ($acl.GetOwner($sidT).Value -notin $trusted) { return $false }
    $write = [System.Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
    foreach ($r in $acl.GetAccessRules($true, $true, $sidT)) {
        if ($r.AccessControlType -ne 'Allow') { continue }
        if ($r.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        if (($r.FileSystemRights -band $write) -and $r.IdentityReference.Value -notin $trusted) { return $false }
    }
    return $true
}

# Load or create the state, so that disable-ssh.ps1 only undoes what we created
if (Test-Path $StateFile) {
    $state = Get-Content $StateFile -Raw | ConvertFrom-Json
    if ($state.InstallMethod -notin @($null, 'preexisting', 'zip', 'capability')) { throw "state.json is invalid" }
    if (-not ($state.PSObject.Properties.Name -contains 'PrevFwOpenSSH')) {
        $state | Add-Member -NotePropertyName PrevFwOpenSSH -NotePropertyValue $null
    }
} else {
    $state = [pscustomobject]@{
        InstallMethod   = $null   # preexisting | zip | capability
        CreatedUser     = $false
        SshdConfigBak   = $null
        SetDefaultShell = $false
        PrevStartType   = $null
        PrevFwOpenSSH   = $null   # state of the Windows rule OpenSSH-Server-In-TCP
        Created         = (Get-Date).ToString('s')
    }
}
function Save-State { $state | ConvertTo-Json | Set-Content -Path $StateFile -Encoding UTF8 }

# --- 1. OpenSSH Server ------------------------------------------------------
Step 'OpenSSH Server'
$svc = Get-Service sshd -ErrorAction SilentlyContinue
if ($svc -and -not $state.InstallMethod) {
    $state.InstallMethod = 'preexisting'
    $state.PrevStartType = [string]$svc.StartType
    Save-State
    Write-Host "sshd already exists (StartType: $($svc.StartType)), using it. DISABLE-SSH restores this StartType."
} elseif (-not $svc) {
    if (Test-Path $ZipPath) {
        Write-Host "Installing from $ZipPath to $InstDir"
        # Work folder below the secured $StateDir (not %TEMP%: a user process
        # could swap files there between extracting and running them)
        $tmp = Join-Path $StateDir 'work'
        Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Path $tmp | Out-Null
        $zipCopy = Join-Path $tmp 'OpenSSH-Win64.zip'
        Copy-Item $ZipPath $zipCopy
        # The stick is writable on the (infected) machine: verify the copy's checksum
        $h = (Get-FileHash $zipCopy -Algorithm SHA256).Hash
        if ($h -ne $ZipSha256) { throw "OpenSSH ZIP tampered with? SHA-256 is $h, expected $ZipSha256" }
        Expand-Archive -Path $zipCopy -DestinationPath $tmp -Force
        $src = Join-Path $tmp 'OpenSSH-Win64'
        if (-not (Test-Path (Join-Path $src 'install-sshd.ps1'))) { throw "Unexpected ZIP content" }
        Remove-Item $InstDir -Recurse -Force -ErrorAction SilentlyContinue
        Move-Item $src $InstDir
        Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
        # Permissions like Program Files (Move would keep those of the work folder)
        & icacls.exe $InstDir /reset /T /Q | Out-Null
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $InstDir 'install-sshd.ps1')
        if ($LASTEXITCODE -ne 0) { throw "install-sshd.ps1 failed ($LASTEXITCODE)" }
        $state.InstallMethod = 'zip'
    } else {
        Write-Host 'No ZIP on the stick, trying the Windows feature (needs internet / Windows Update)...'
        Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null
        $state.InstallMethod = 'capability'
    }
    Save-State
}

# sshd reads its config and the admin keys from ProgramData\ssh. If that folder
# existed before and a normal user (malware) may write there, every line we
# keep from it would be attacker controlled. Refuse instead of trusting it.
foreach ($p in @($SshData, (Join-Path $SshData 'sshd_config'), (Join-Path $SshData 'administrators_authorized_keys'))) {
    if ((Test-Path -LiteralPath $p) -and -not (Test-NoForeignWrite $p)) {
        throw "$p is writable by non-admins or is a junction/symlink. Not trusting it. Check its owner and permissions (icacls `"$p`") and fix or remove it, then run again."
    }
}
Write-Host "Checked ${SshData} (where present): no junctions, no write access for non-admins."

# Start once so that host keys and the default sshd_config get created
# A disabled service cannot be started; the original StartType is in state.json.
if ((Get-Service sshd).StartType -eq 'Disabled') {
    Write-Host 'sshd is disabled - setting it to Manual for now.'
    Set-Service sshd -StartupType Manual
}
Start-Service sshd
Start-Sleep -Seconds 2
Stop-Service sshd

# --- 2. Local admin ---------------------------------------------------------
Step "Local user $WinUser"
$adminGroup = Get-LocalGroup -SID $SidAdmins
if (-not (Get-LocalUser -Name $WinUser -ErrorAction SilentlyContinue)) {
    Add-Type -AssemblyName System.Web
    $pw = ConvertTo-SecureString ([System.Web.Security.Membership]::GeneratePassword(32, 6)) -AsPlainText -Force
    New-LocalUser -Name $WinUser -Password $pw -PasswordNeverExpires `
        -Description 'Temporary analysis access (desinfect)' | Out-Null
    $state.CreatedUser = $true
    Save-State
    Write-Host "Created $WinUser (random password, login only with the SSH key)."
} else {
    Write-Host "$WinUser already exists, reusing it."
}
# Get-LocalGroupMember fails on orphaned SIDs, so simply add
try {
    Add-LocalGroupMember -Group $adminGroup -Member $WinUser
} catch [Microsoft.PowerShell.Commands.MemberExistsException] {
    Write-Host "$WinUser is already an administrator."
}

# --- 3. Key + sshd_config ---------------------------------------------------
Step 'SSH key and sshd_config'
$akFile = Join-Path $SshData 'administrators_authorized_keys'
$existing = @()
if (Test-Path $akFile) { $existing = Get-Content $akFile }
if ($existing -notcontains $PubKey) { Add-Content -Path $akFile -Value $PubKey -Encoding ASCII }
# sshd only accepts the file if nobody but Administrators and SYSTEM has access
& icacls.exe $akFile /inheritance:r /grant "*${SidAdmins}:F" /grant "*${SidSystem}:F" | Out-Null

$cfg = Join-Path $SshData 'sshd_config'
$bak = "$cfg.desinfect-bak"   # fixed path, never taken from state.json
if (-not $state.SshdConfigBak -or -not (Test-Path $bak)) {
    Copy-Item $cfg $bak -Force
    $state.SshdConfigBak = $bak
    Save-State
}
# Put our options at the VERY TOP: in sshd the first match wins, and at the
# end of the file they would land inside the "Match Group administrators" block.
$orig = Get-Content $bak
$header = @(
    '# --- desinfect (removed by disable-ssh.ps1) ---',
    'PubkeyAuthentication yes',
    'PasswordAuthentication no',
    'KbdInteractiveAuthentication no',
    "AllowUsers $WinUser",
    '# --- /desinfect ---',
    ''
)
Set-Content -Path $cfg -Value ($header + $orig) -Encoding ASCII

$regPath = 'HKLM:\SOFTWARE\OpenSSH'
if (-not (Test-Path $regPath)) { New-Item -Path $regPath -Force | Out-Null }
if (-not (Get-ItemProperty -Path $regPath -Name DefaultShell -ErrorAction SilentlyContinue)) {
    New-ItemProperty -Path $regPath -Name DefaultShell -PropertyType String -Force `
        -Value "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" | Out-Null
    $state.SetDefaultShell = $true
    Save-State
}

# --- 4. Firewall ------------------------------------------------------------
Step "Firewall: TCP 22 only from $ApNet"
# Windows' own rule (capability install) allows port 22 from ALL networks -
# disable it for the duration of the analysis, remember its state.
$winRule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
if ($winRule) {
    if ($null -eq $state.PrevFwOpenSSH) {
        $state.PrevFwOpenSSH = [string]$winRule.Enabled   # 'True' / 'False'
        Save-State
    }
    Disable-NetFirewallRule -Name 'OpenSSH-Server-In-TCP'
    Write-Host 'Disabled the Windows rule OpenSSH-Server-In-TCP (all networks).'
}
Remove-NetFirewallRule -Name $FwRule -ErrorAction SilentlyContinue
New-NetFirewallRule -Name $FwRule -DisplayName 'Desinfect SSH (temporary)' `
    -Direction Inbound -Protocol TCP -LocalPort 22 -RemoteAddress $ApNet `
    -Profile Any -Action Allow | Out-Null

Set-Service sshd -StartupType Automatic
Start-Service sshd

# --- 5. Wi-Fi ---------------------------------------------------------------
Step "Wi-Fi $WifiSsid"
$adapters = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.NdisPhysicalMedium -eq 9 })
if ($adapters) {
    $adapters | ForEach-Object { Write-Host "Wi-Fi adapter: $($_.Name) ($($_.InterfaceDescription)), status $($_.Status)" }
} else {
    Write-Host 'No Wi-Fi adapter found - is Wi-Fi switched off (airplane mode)?' -ForegroundColor Yellow
}
$xml = @"
<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>$WifiSsid</name>
  <SSIDConfig><SSID><name>$WifiSsid</name></SSID></SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>auto</connectionMode>
  <MSM><security>
    <authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption>
    <sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>$WifiPsk</keyMaterial></sharedKey>
  </security></MSM>
</WLANProfile>
"@
$xmlFile = Join-Path $StateDir 'wlan.xml'
Set-Content -Path $xmlFile -Value $xml -Encoding UTF8
& netsh.exe wlan add profile filename="$xmlFile" user=all | Out-Host
Remove-Item $xmlFile -Force
& netsh.exe wlan connect name="$WifiSsid" | Out-Host

$ip = $null
for ($i = 0; $i -lt 30 -and -not $ip; $i++) {
    Start-Sleep -Seconds 2
    $ip = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
          Where-Object { $_.IPAddress -like ($ApAddr -replace '\.\d+$', '.*') -and $_.IPAddress -ne $ApAddr } |
          Select-Object -First 1 -ExpandProperty IPAddress
}

Write-Host ''
if ($ip) {
    Write-Host "DONE. Access:  ssh $WinUser@$ip" -ForegroundColor Green
} else {
    Write-Host "SSH is active, but no IP from $ApNet was assigned." -ForegroundColor Yellow
    Write-Host 'Is the access point running (./run.sh up on the helper laptop)? Is Wi-Fi switched on here?'
    Write-Host 'Note: the firewall only allows SSH from the access point network, not from a LAN.'
}
Write-Host 'To remove everything again: run DISABLE-SSH.cmd on the stick.'
Stop-Transcript | Out-Null
