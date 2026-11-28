#Requires -RunAsAdministrator
<#
  Undoes everything enable-ssh.ps1 created (according to %ProgramData%\desinfect\state.json).
#>
$ErrorActionPreference = 'Continue'

$WifiSsid  = '__WIFI_SSID__'
$PubKey    = '__SSH_PUBKEY__'
$WinUser   = '__WIN_USER__'

$StateDir  = Join-Path $env:ProgramData 'desinfect'
$StateFile = Join-Path $StateDir 'state.json'
$SshData   = Join-Path $env:ProgramData 'ssh'
$InstDir   = Join-Path $env:ProgramFiles 'OpenSSH-desinfect'
$FwRule    = 'Desinfect-SSH-In'

function Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }

if (-not (Test-Path $StateFile)) {
    Write-Host "No state file ($StateFile) found - nothing to undo? Removing only the Wi-Fi profile, firewall rule and key." -ForegroundColor Yellow
    $state = [pscustomobject]@{ InstallMethod = $null; CreatedUser = $false; SshdConfigBak = $null; SetDefaultShell = $false; PrevStartType = $null }
} else {
    # Only trust a state file owned by Administrators/SYSTEM (see enable-ssh.ps1)
    $sidT = [System.Security.Principal.SecurityIdentifier]
    $acl = Get-Acl $StateDir
    $bad = ($acl.GetOwner($sidT).Value -notin @('S-1-5-32-544', 'S-1-5-18')) -or (-not $acl.AreAccessRulesProtected) -or
           @($acl.GetAccessRules($true, $true, $sidT) | Where-Object { $_.IdentityReference.Value -notin @('S-1-5-32-544', 'S-1-5-18') }).Count -gt 0
    if ($bad) { throw "$StateDir has a foreign owner or permissions - not using the state file. Please check by hand." }
    $state = Get-Content $StateFile -Raw | ConvertFrom-Json
    if ($state.InstallMethod -notin @($null, 'preexisting', 'zip', 'capability')) { throw "state.json is invalid" }
}

Step "Removing Wi-Fi profile $WifiSsid"
& netsh.exe wlan disconnect | Out-Null
& netsh.exe wlan delete profile name="$WifiSsid" | Out-Host

Step "Removing firewall rule $FwRule"
Remove-NetFirewallRule -Name $FwRule -ErrorAction SilentlyContinue

Step 'Stopping sshd'
Stop-Service sshd -Force -ErrorAction SilentlyContinue

Step "Removing user $WinUser"
if ($state.CreatedUser) {
    $u = Get-LocalUser -Name $WinUser -ErrorAction SilentlyContinue
    if ($u) {
        $sid = $u.SID.Value
        Remove-LocalUser -Name $WinUser
        Get-CimInstance Win32_UserProfile | Where-Object { $_.SID -eq $sid } | Remove-CimInstance
        Write-Host "Removed $WinUser and its profile."
    }
} else {
    Write-Host "$WinUser was not created by enable-ssh - keeping it."
}

Step 'Removing the SSH key'
$akFile = Join-Path $SshData 'administrators_authorized_keys'
if (Test-Path $akFile) {
    $rest = @(Get-Content $akFile | Where-Object { $_ -ne $PubKey })
    if ($rest.Count -eq 0) { Remove-Item $akFile -Force }
    else { Set-Content -Path $akFile -Value $rest -Encoding ASCII }
}

Step 'Restoring sshd_config'
$cfg = Join-Path $SshData 'sshd_config'
if (Test-Path "$cfg.desinfect-bak") {   # fixed path, not taken from state.json
    Move-Item "$cfg.desinfect-bak" $cfg -Force
}
if ($state.SetDefaultShell) {
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -ErrorAction SilentlyContinue
}

Step 'OpenSSH Server'
switch ($state.InstallMethod) {
    'zip' {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $InstDir 'uninstall-sshd.ps1')
        Remove-Item $InstDir -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item $SshData -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host 'Removed the OpenSSH Server installed from the stick.'
    }
    'capability' {
        Remove-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null
        Remove-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
        Remove-Item $SshData -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host 'Removed the Windows feature OpenSSH Server.'
    }
    'preexisting' {
        if ($state.PrevStartType) { Set-Service sshd -StartupType $state.PrevStartType }
        if ($state.PrevStartType -eq 'Automatic') { Start-Service sshd }
        Write-Host "sshd existed before - only restored its StartType ($($state.PrevStartType))."
        if ($state.PrevFwOpenSSH -eq 'True') {
            Enable-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
            Write-Host 'Re-enabled the Windows rule OpenSSH-Server-In-TCP (it was on before).'
        }
    }
    default { Write-Host 'Nothing to uninstall.' }
}

Remove-Item $StateDir -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "`nDONE. Temporary SSH access has been removed." -ForegroundColor Green
