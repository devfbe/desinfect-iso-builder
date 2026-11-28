#Requires -RunAsAdministrator
<#
  Reads BitLocker status and recovery keys of all drives and writes them to the
  stick (keys\). Optional: create a missing recovery key, then shut down fully
  (no Fast Startup -> Linux can open the disk cleanly).
#>
$ErrorActionPreference = 'Stop'

$KeyDir = Join-Path $PSScriptRoot 'keys'
New-Item -ItemType Directory -Force -Path $KeyDir | Out-Null
$OutFile = Join-Path $KeyDir ("bitlocker-{0}-{1:yyyyMMdd-HHmmss}.txt" -f $env:COMPUTERNAME, (Get-Date))

$out = [System.Collections.Generic.List[string]]::new()
function Say($s = '') { Write-Host $s; $out.Add($s) }

Say "BitLocker keys of $env:COMPUTERNAME, created $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
Say ('=' * 70)

$vols = $null
try { $vols = Get-BitLockerVolume } catch {
    Say "Get-BitLockerVolume not available: $($_.Exception.Message)"
}

$missing = @()
foreach ($v in $vols) {
    Say ''
    Say "Drive $($v.MountPoint)  ($($v.VolumeType))"
    Say "  Status:      $($v.VolumeStatus), $($v.EncryptionPercentage) %"
    Say "  Protection:  $($v.ProtectionStatus)"
    Say "  Method:      $($v.EncryptionMethod)"
    $rp = @($v.KeyProtector | Where-Object KeyProtectorType -eq 'RecoveryPassword')
    foreach ($p in $rp) {
        Say "  Key ID:       $($p.KeyProtectorId)"
        Say "  RECOVERY KEY: $($p.RecoveryPassword)"
    }
    $types = ($v.KeyProtector | ForEach-Object KeyProtectorType) -join ', '
    Say "  Protectors:  $types"
    if ($v.VolumeStatus -ne 'FullyDecrypted' -and $rp.Count -eq 0) {
        if ($v.KeyProtector.Count -eq 0) {
            Say '  NOTE: encrypted, but without a protector ("waiting for activation").'
            Say '        The key is stored in the clear -> bitlocker-open on Linux uses it'
        } else {
            Say '  NOTE: NO recovery key present!'
            $missing += $v
        }
    }
}

foreach ($v in $missing) {
    $a = Read-Host "`nCreate a recovery key for $($v.MountPoint)? (y/n)"
    if ($a -match '^[yYjJ]') {
        $r = Add-BitLockerKeyProtector -MountPoint $v.MountPoint -RecoveryPasswordProtector
        $p = $r.KeyProtector | Where-Object KeyProtectorType -eq 'RecoveryPassword' | Select-Object -Last 1
        Say "New for $($v.MountPoint):"
        Say "  Key ID:       $($p.KeyProtectorId)"
        Say "  RECOVERY KEY: $($p.RecoveryPassword)"
    }
}

# Write what we have now: the fallback below must never cost us the keys.
Set-Content -Path $OutFile -Value $out -Encoding UTF8
Write-Host "Saved: $OutFile" -ForegroundColor Green

# Raw manage-bde output as a fallback (e.g. if the PowerShell module is missing).
# manage-bde may write to stderr for unencrypted drives; with 'Stop' that would abort.
$ErrorActionPreference = 'Continue'
Say ''
Say ('=' * 70)
Say 'manage-bde -status / -protectors -get:'
foreach ($line in (& manage-bde.exe -status 2>&1)) { $out.Add([string]$line) }
foreach ($drv in (Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3').DeviceID) {
    foreach ($line in (& manage-bde.exe -protectors -get $drv 2>&1)) { $out.Add([string]$line) }
}

Set-Content -Path $OutFile -Value $out -Encoding UTF8
Write-Host ''
Write-Host "Saved with manage-bde details: $OutFile" -ForegroundColor Green
Write-Host 'WARNING: anyone with this key can read the disk.' -ForegroundColor Yellow
Write-Host '         Delete the file from the stick after the work, or give it to the owner.' -ForegroundColor Yellow

Write-Host ''
Write-Host 'For Linux, Windows must be shut down FULLY (no Fast Startup),'
Write-Host 'otherwise NTFS can only be mounted read-only.'
$a = Read-Host 'Shut down fully now? (y/n)'
if ($a -match '^[yYjJ]') { & shutdown.exe /s /t 5 /f }
